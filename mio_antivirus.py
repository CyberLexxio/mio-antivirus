#!/usr/bin/env python3
"""
Mio Antivirus - scanner con interfaccia grafica

Controlla file e cartelle con piu' metodi insieme, isola le minacce in quarantena e si aggiorna da solo.
Solo libreria standard di Python (tkinter incluso). Scansioni su richiesta e tre controlli
automatici leggeri (file nuovi, chiavette USB, settimanale). Non blocca i file mentre si aprono:
va usato insieme alla protezione gia' presente nel sistema.
"""
import hashlib
import base64
import importlib.metadata
import importlib.util
import io
import json
import math
import os
import platform
import traceback
import queue
import re
import shlex
import shutil
import signal
import site
import socket
import sqlite3
import stat
import struct
import subprocess
import tempfile
import sys
import threading
import time
import uuid
import webbrowser
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

APP_DIR = Path.home() / ".mio_antivirus"
CONFIG_FILE = APP_DIR / "config.json"
FEEDS_DIR = APP_DIR / "feeds"
QUARANTINE_DIR = APP_DIR / "quarantena"

APP_VERSION = "13.0"
CACHE_STAMP = "9.9"  # cambia solo se vanno ricontrollati tutti i file: non a ogni nuova versione
DOWNLOADS = 5  # quanti elenchi si scaricano insieme
# quanto pesa ogni file del motore sullo scaricamento delle sue firme
FRESH_WEIGHT = {"daily": 0.30, "main": 0.68, "bytecode": 0.02}
SIZE_UNIT = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3}
UPDATE_HOURS = 6  # ogni quante ore si cercano database, elenchi e regole nuove
UA = "MioAntivirus/" + APP_VERSION

# ----------------------------------------------------------------- Windows, Linux e macOS
MAC = sys.platform == "darwin"
IS_32 = sys.maxsize <= 2 ** 32
UI_FONT = "Segoe UI" if os.name == "nt" else "Helvetica Neue" if MAC else "DejaVu Sans"
MONO_FONT = "Consolas" if os.name == "nt" else "Menlo" if MAC else "DejaVu Sans Mono"
ENGINE_DIR = APP_DIR / "firme"       # fuori da Windows le firme del motore principale stanno qui
SYSTEM_DB = Path("/var/lib/clamav")  # Linux: le scarica e le tiene aggiornate il servizio del sistema
DESKTOP_ENTRY = "mio-antivirus.desktop"
LAUNCH_LABEL = "com.cyberlexxio.mioantivirus"
CRON_OFF = "#MioAntivirus-disattivato: "
UNIX_KINDS = ("desktop", "systemd", "plist", "cron")
# cartelle del sistema: quello che c'e' dentro non si sposta mai da solo
SYSTEM_ROOTS = (("/System", "/usr", "/bin", "/sbin", "/Library/Apple", "/private/etc") if MAC else
                ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/etc"))
# programmi installati: per metterli li' servono i permessi di amministratore
SOFTWARE_ROOTS = ("/Applications",) if MAC else ("/opt", "/snap", "/app", "/usr/local", "/var/lib/flatpak")
# interpreti: eseguono quello che gli si passa, quindi non contano come "programma conosciuto"
UNIX_INTERPRETER_RE = re.compile(r"(?:python|ruby|perl|php|lua)[\d.]*|bash|sh|dash|zsh|ksh|fish|node|nodejs|java|pwsh|"
                                 r"osascript")


def system_file():
    return "file di Windows" if os.name == "nt" else "file di sistema"

# Elenchi di hash gratuiti. needs_key = serve la Auth-Key gratuita di abuse.ch.
# merge = l'elenco copre solo un periodo recente, quindi i nuovi hash si AGGIUNGONO ai vecchi.
# Elenchi pubblici senza chiave. "fam" = gruppo di origine: un file presente in almeno due gruppi diversi
# e' considerato confermato.
_GH = "https://raw.githubusercontent.com/"
_AMIT = _GH + "amitambekar510/Malicious-Hash-Threat-List/main/hashes/"
_PRX = _GH + "openprx/prx-sd-signatures/main/hashes/"
_RM = _GH + "romainmarcoux/malicious-hash/main/"
FEEDS = [dict(id=i, fam=f, url=u, merge=m, needs_key=False, name=f"Elenco {n}") for n, (i, f, u, m) in enumerate([
    ("signature_base", "sigbase", _GH + "Neo23x0/signature-base/master/iocs/hash-iocs.txt", False),
    ("agg_sha256_a", "rm", _RM + "full-hash-sha256-aa.txt", False),
    ("agg_sha256_b", "rm", _RM + "full-hash-sha256-ab.txt", False),
    ("agg_md5_a", "rm", _RM + "full-hash-md5-aa.txt", False),
    ("agg_sha1_a", "rm", _RM + "full-hash-sha1-aa.txt", False),
    ("prx_bazaar", "prx", _PRX + "sha256/malwarebazaar.txt", True),
    ("prx_urlhaus", "prx", _PRX + "sha256/urlhaus.txt", True),
    ("prx_threatfox", "prx", _PRX + "md5/threatfox.txt", True),
    ("amit_sha256_a", "amit", _AMIT + "sha256/malicious_SHA256_hashes_aa.txt", False),
    ("amit_sha256_b", "amit", _AMIT + "sha256/malicious_SHA256_hashes_ab.txt", False),
    ("amit_sha256_c", "amit", _AMIT + "sha256/malicious_SHA256_hashes_ac.txt", False),
    ("amit_md5_a", "amit", _AMIT + "md5/Malicious_md5_hashes_aa.txt", False),
    ("amit_md5_b", "amit", _AMIT + "md5/malicious_md5_hashes_ab.txt", False),
    ("amit_sha1_a", "amit", _AMIT + "sha1/malicious_SHA1_hashes-aa.txt", False),
    ("len_md5", "len", _GH + "Len-Stevens/MD5-Malware-Hashes/master/MD5%20Hahses.zip", False),
    ("lab_a", "eset", "https://codeload.github.com/eset/malware-ioc/zip/refs/heads/master", False),
    ("lab_b", "talos", "https://codeload.github.com/Cisco-Talos/IOCs/zip/refs/heads/main", False),
    ("lab_c", "sophos", "https://codeload.github.com/sophoslabs/IoCs/zip/refs/heads/master", False),
    ("ric_1", "ricerca", "https://codeload.github.com/mandiant/iocs/zip/refs/heads/master", False),
    ("ric_2", "ricerca", "https://codeload.github.com/volexity/threat-intel/zip/refs/heads/main", False),
    ("ric_3", "ricerca", "https://codeload.github.com/AssoEchap/stalkerware-indicators/zip/refs/heads/master", False),
    ("ric_4", "ricerca", "https://codeload.github.com/AmnestyTech/investigations/zip/refs/heads/master", False),
    ("ric_5", "ricerca", "https://codeload.github.com/citizenlab/malware-indicators/zip/refs/heads/master", False),
    ("ric_6", "ricerca", "https://codeload.github.com/PaloAltoNetworks/Unit42-timely-threat-intel/zip/refs/heads/main", False),
    ("ric_7", "ricerca", "https://codeload.github.com/DoctorWebLtd/malware-iocs/zip/refs/heads/master", False),
    ("ric_8", "ricerca", "https://codeload.github.com/avast/ioc/zip/refs/heads/master", False),
], 1)]


# Firme aggiuntive per il motore: riconoscono anche varianti, non solo file identici.
# Ogni file viene provato dal motore prima di essere installato.
_INTER = _GH + "interserver/clamav-unofficial/master/"
_SWIN = "https://ftp.swin.edu.au/sanesecurity/"
SIG_FEEDS = [
    ("extra_inter.hdb", _INTER + "interserver256.hdb"),
    ("extra_inter_shell.hdb", _INTER + "shell.hdb"),
    ("extra_inter_shell.ldb", _INTER + "shell.ldb"),
    ("extra_ditekshen.ldb", _GH + "ditekshen/detection/master/clamav/clamav.ldb"),
    ("extra_rfxn.hdb", "https://www.rfxn.com/downloads/rfxn.hdb"),
    ("extra_rfxn.ndb", "https://www.rfxn.com/downloads/rfxn.ndb"),
    ("extra_sane_macro.ndb", _SWIN + "badmacro.ndb"),
    ("extra_sane_rogue.hdb", _SWIN + "rogue.hdb"),
    ("extra_sane_winnow.hdb", _SWIN + "winnow_malware.hdb"),
]


def engine_db_dir():
    """Cartella dei database del motore."""
    exe = find_clam_tool("clamscan")
    if os.name != "nt":  # fuori da Windows sta tra i file del programma
        if not exe:
            return None
        ENGINE_DIR.mkdir(parents=True, exist_ok=True)
        return ENGINE_DIR
    if exe and (Path(exe).parent / "database").is_dir():
        return Path(exe).parent / "database"
    return None


def database_state():
    """Per sapere se un aggiornamento ha cambiato qualcosa nel database del motore."""
    folder = engine_db_dir()
    try:
        return sorted((f.name, f.stat().st_size, f.stat().st_mtime_ns) for f in folder.iterdir()
                      if f.is_file() and f.suffix.lower() != ".dat") if folder else []
    except OSError:
        return []


def database_missing():
    """True se la cartella del motore c'e' ma dentro non ci sono le sue firme."""
    folder = engine_db_dir()
    try:
        return bool(folder) and not any(f.suffix.lower() in (".cvd", ".cld") for f in folder.iterdir())
    except OSError:
        return False


# Alcune firme aggiuntive scambiano il programma del secondo motore per un virus: lo riconosco dalla sua
# impronta, e solo se e' identico a quello messo dall'installazione.
OWN_SAFE = "mio_motore.sfp"  # elenco di file sicuri del motore principale


def own_engine_files():
    """(impronta, dimensione) dei programmi del secondo motore, se identici a quelli installati."""
    try:
        files = importlib.metadata.distribution("yara-x")
        files, locate = files.files or [], files.locate_file
    except Exception:
        return []
    out = []
    for item in files:
        if item.suffix.lower() not in (".pyd", ".dll", ".exe", ".so", ".dylib") or not item.hash \
                or item.hash.mode != "sha256":
            continue
        try:
            data = Path(locate(item)).read_bytes()
        except OSError:
            continue
        digest = hashlib.sha256(data)
        if base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode() == item.hash.value:
            out.append((digest.hexdigest(), len(data)))
    return out


def protect_own_engine(files):
    """Segna quei file come sicuri per il motore principale. True se l'elenco e' cambiato.
    Le righe delle versioni precedenti restano: servono per le copie ancora in giro."""
    db = engine_db_dir()
    if not db or not files:
        return False
    target = db / OWN_SAFE
    try:
        old = set(target.read_text(encoding="ascii").split())
    except (OSError, ValueError):
        old = set()
    new = old | {f"{sha}:{size}:Mio.Motore" for sha, size in files}
    if new == old:
        return False
    write_atomic(target, ("\n".join(sorted(new)) + "\n").encode("ascii"))
    return True


def forget_own_engine_alerts(files):
    """Toglie da File sospetti il secondo motore e il pacchetto da cui e' stato installato. Ritorna quanti."""
    hashes = {sha for sha, _ in files}
    removed = 0
    for item in suspects_load() if hashes else []:
        path = item["path"]
        try:
            if os.path.getsize(path) > 64 * 1024 * 1024:
                continue
            same = hash_sha256(path) in hashes
            if not same and zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as z:
                    same = any(hashlib.sha256(z.read(i)).hexdigest() in hashes for i in z.infolist()
                               if i.filename.startswith("yara_x/") and i.filename.endswith((".pyd", ".so"))
                               and i.file_size <= 64 * 1024 * 1024)
        except Exception as e:
            debug(f"file sospetti, controllo {path}: {e!r}")
            continue
        if same:
            suspects_remove(path)
            debug(f"falso allarme sul secondo motore tolto da File sospetti: {path}")
            removed += 1
    return removed


def signature_loads(path):
    """True se il motore riesce a caricare il file di firme: uno difettoso bloccherebbe tutto il motore."""
    exe = find_clam_tool("clamscan")
    probe = path.with_name("prova_firme.txt")
    probe.write_text("prova", encoding="ascii")
    r = subprocess.run([exe, "-d", str(path), "--no-summary", str(probe)], capture_output=True,
                       timeout=180, creationflags=NO_WINDOW)
    return r.returncode in (0, 1)


def install_signature(name, data, db_dir):
    """Prova le firme scaricate e solo se funzionano le mette al loro posto. Ritorna quante sono."""
    work = APP_DIR / "firme_in_prova"
    work.mkdir(parents=True, exist_ok=True)
    temp = work / name
    temp.write_bytes(data)
    try:
        count = sum(1 for line in data.splitlines() if line.strip() and not line.startswith(b"#"))
        if not count or not signature_loads(temp):
            raise RuntimeError("il motore non riesce a leggerlo")
        shutil.copyfile(temp, db_dir / (name + ".nuovo"))
        os.replace(db_dir / (name + ".nuovo"), db_dir / name)
        return count
    finally:
        temp.unlink(missing_ok=True)


def load_index(feeds):
    """Tutti gli elenchi in un unico indice: impronta -> gruppi di origine (bit)."""
    bits, index = {}, {}
    for f in feeds:
        bit = bits.setdefault(f.get("fam", f["id"]), 1 << len(bits))
        for h in load_set(f["id"]):
            index[h] = index.get(h, 0) | bit
    for h in verified_threats():  # quelle controllate dal creatore
        index[h] = index.get(h, 0) | bits.setdefault("creatore", 1 << len(bits))
    return index

# impronte di file vuoti: non devono mai far scattare un allarme
TRIVIAL_HASHES = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}

EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
            ".jar", ".msi", ".apk", ".sh", ".lnk", ".hta", ".docm", ".xlsm"}
HASH_MAX_SIZE = 100 * 1024 * 1024  # le impronte si calcolano solo su file fino a 100 MB
CLAM_MAX_SIZE = 100 * 1024 * 1024
# tipi di file su cui ha senso cercare le impronte delle minacce (programmi, script, archivi, documenti)
HASH_EXT = EXEC_EXT | {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".gz", ".tar", ".xz", ".bz2", ".doc",
                       ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf", ".dat", ".bin", ".sys",
                       ".ocx", ".cpl", ".jse", ".vbe", ".wsf", ".reg", ".dmg", ".pkg", ".deb", ".rpm", ".ps1xml"}
# file che non possono contenere programmi: immagini, audio, video, font. Si saltano per andare piu' veloci.
SKIP_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".tif", ".tiff", ".heic", ".mp3",
            ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".wav", ".flac", ".ogg", ".m4a", ".aac",
            ".webm", ".ttf", ".otf", ".woff", ".woff2", ".log", ".md"}
# Il file di prova standard degli antivirus (EICAR): innocuo, serve a vedere se l'antivirus lo riconosce.
# Unito solo all'avvio, cosi' il programma stesso (anche compilato) non viene preso per il file di prova.
TEST_FILE = "".join((r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")).encode()
TEST_SIZE = range(len(TEST_FILE), 129)  # per lo standard: quella stringa, al massimo 128 byte in tutto
PARTIAL_EXT = {".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload"}  # scaricamenti a meta'
WINDOWS_SOURCE = "Protezione di Windows"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CLOUD_ONLY = 0x1000 | 0x40000 | 0x400000  # file che sta solo nel cloud: leggerlo lo scaricherebbe
# MD5 (32), SHA-1 (40) e SHA-256 (64 caratteri esadecimali)
# es. "fattura.pdf.exe": un programma travestito da documento
DECEPTIVE_RE = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|zip)\s*\.(exe|scr|com|bat|cmd|pif|vbs|js|hta)$", re.I)
HASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")

DEFAULT_CONFIG = {
    "custom_urls": "",
    "feed_updated": {},
    "feed_counts": {},
    "last_freshclam": "mai",
    "fresh_pause": 0,
    "last_quick": "mai",
    "last_full": "mai",
    "tray_hint": False,
    "auto_download": True,
    "auto_programs": True,
    "auto_startup": True,
    "auto_ext": True,
    "auto_usb": True,
    "auto_weekly": True,
    "auto_guard": True,        # guardia documenti (comportamento da ransomware)
    "auto_defense": True,      # autodifesa
    "guard_trusted": [],       # impronte dei programmi che hai riattivato tu
    "privacy_ok": 0,           # numero dell'informativa accettata con il tasto "Accetto"
    "report_backfill": False,  # messo in coda anche quello che c'era gia'
    "daily_sent": "",          # giorno dell'ultima segnalazione automatica
    "last_update": "",         # ultimo aggiornamento completo riuscito
    "language": "",            # lingua delle scritte
    "language_stamp": ""       # quale scelta del Setup e' gia' stata presa
}


# ----------------------------------------------------------------- utilita'
class _On:
    """Opzione sempre attiva: nessuna casella da selezionare."""
    @staticmethod
    def get():
        return True


# ----------------------------------------------------------------- lingue
# Il programma e' scritto in italiano; le altre lingue sono nel catalogo in fondo a questo file (cosi' arrivano anche
# con l'aggiornamento automatico). Cronologia, registro e segnalazioni restano in italiano: si traduce solo quello
# che si vede a schermo.
LANGUAGES = (("it", "Italiano"), ("en", "English"), ("es", "Español"), ("fr", "Français"), ("de", "Deutsch"),
             ("pt", "Português"), ("pl", "Polski"), ("ru", "Русский"), ("zh", "简体中文"), ("ja", "日本語"))
LANG = "it"
_exact, _patterns, _tr_cache = {}, [], {}


def load_catalog(lang):
    """(traduzioni esatte, schemi per le scritte con parti variabili) di una lingua del catalogo."""
    exact, patterns, key = {}, [], None
    for line in CATALOG.split("\n"):
        if line.startswith("@@ "):
            key = line[3:].replace("\\n", "\n")
        elif key is not None and line.startswith(lang + " "):
            exact[key] = line[len(lang) + 1:].replace("\\n", "\n")
    for key, value in exact.items():
        parts = re.split(r"\{\d\}", key)
        if len(parts) == 1:
            continue
        # con poco testo fisso lo schema prenderebbe qualsiasi cosa: allora nelle parti variabili solo numeri
        group = r"(.*?)" if sum(ch.isalpha() for ch in "".join(parts)) >= 5 else r"([\d.,:/]+)"
        regex = re.compile(r"\A" + group.join(map(re.escape, parts)) + r"\Z", re.DOTALL)
        order = [int(n) for n in re.findall(r"\{(\d)\}", key)]
        patterns.append((len("".join(parts)), parts[0], parts[-1], regex, order, value))
    patterns.sort(key=lambda p: -p[0])  # prima gli schemi piu' precisi
    return exact, patterns


def set_language(code):
    global LANG, _exact, _patterns
    LANG = code if code in dict(LANGUAGES) else "it"
    _exact, _patterns = load_catalog(LANG) if LANG != "it" else ({}, [])
    _tr_cache.clear()


def fill(template, values):
    return re.sub(r"\{(\d)\}", lambda m: str(values[int(m.group(1))]), template)


def tr(text):
    """La scritta nella lingua scelta; se non e' nel catalogo resta com'e'."""
    if LANG == "it" or not text:
        return text
    found = _tr_cache.get(text)
    if found is None:
        if len(_tr_cache) > 3000:
            _tr_cache.clear()
        found = _tr_cache[text] = _translate(str(text), 0)
    return found


def tf(template, *values):
    """Come tr, per le frasi composte qui: "Percorso: {0}" con i valori gia' pronti."""
    return fill(template if LANG == "it" else _exact.get(template, template), values)


def _translate(text, depth):
    if text in _exact:
        return _exact[text]
    core = text.strip()
    if not core or depth > 4:
        return text
    for _size, start, end, regex, order, value in _patterns:
        if text.startswith(start) and text.endswith(end):
            match = regex.match(text)
            if match:  # anche le parti variabili si traducono, tranne i percorsi
                return fill(value, {n: part if "\\" in part else _translate(part, depth + 1)
                                    for n, part in zip(order, match.groups())})
    if core != text:
        return text.replace(core, _translate(core, depth), 1)
    if "\n" in text:
        return "\n".join(_translate(line, depth + 1) for line in text.split("\n"))
    head, sep, tail = text.rpartition(": ")
    if sep and tail in _exact:
        return _translate(head, depth + 1) + sep + _exact[tail]
    parts = text.split(", ")
    if len(parts) > 1 and all(p in _exact or (p.isascii() and p.isalpha()) for p in parts):  # elenco di voci
        return ", ".join(_exact.get(p, p) for p in parts)
    return text


def unix_language():
    """La lingua di Linux o macOS, se e' tra quelle del programma."""
    code = ""
    if MAC:
        found = re.search(r"[a-z]{2}", output_of(["defaults", "read", "-g", "AppleLanguages"], timeout=5))
        code = found[0] if found else ""
    if not code:
        value = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
        code = value.split(".")[0].split("_")[0].lower()
    if code in ("", "c", "posix"):
        return "it"
    return code if code in dict(LANGUAGES) else "en"


def windows_language():
    """La lingua del sistema, se e' tra quelle del programma."""
    if os.name != "nt":
        return unix_language()
    try:
        import ctypes
        primary = ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF
    except (AttributeError, OSError):
        return "en"
    return {0x10: "it", 0x09: "en", 0x0A: "es", 0x0C: "fr", 0x07: "de", 0x16: "pt", 0x15: "pl", 0x19: "ru",
            0x04: "zh", 0x11: "ja"}.get(primary, "en")


def choose_language(cfg, had_config):
    """La lingua scelta nel Setup (file lingua.txt) vale finche' non la cambi dal programma."""
    try:
        note = BASE_FILE.with_name("lingua.txt")
        code, stamp = note.read_text(encoding="utf-8-sig").strip().lower(), str(note.stat().st_mtime_ns)
    except (OSError, ValueError):
        code, stamp = "", ""
    known = dict(LANGUAGES)
    if code in known and stamp != cfg.get("language_stamp"):
        cfg["language"], cfg["language_stamp"] = code, stamp
    elif cfg.get("language") not in known:  # chi aveva gia' il programma resta in italiano
        cfg["language"] = "it" if had_config else windows_language()
    else:
        return cfg["language"]
    save_config(cfg)
    return cfg["language"]


# codici di Windows delle lingue, come li usa il Setup
SETUP_LANGUAGE_IDS = {"it": 1040, "en": 1033, "es": 1034, "fr": 1036, "de": 1031, "pt": 1046, "pl": 1045, "ru": 1049,
                      "zh": 2052, "ja": 1041}


def remember_for_setup(code):
    """Il Setup successivo propone la lingua scelta nel programma."""
    if os.name != "nt":
        return
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\MioAntivirus", 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "Lingua", 0, winreg.REG_SZ, str(SETUP_LANGUAGE_IDS[code]))
    except (OSError, KeyError):
        pass  # installato con un Setup senza scelta della lingua


def fit_buttons(root, buttons, minimum, font):
    """Tasti tutti larghi uguali, abbastanza per la scritta piu' lunga nella lingua scelta."""
    try:
        measure = tkfont.Font(root=root, font=font).measure
        need = max(measure(b.cget("text")) for b in buttons) / max(1, measure("0"))
        for button in buttons:
            button.config(width=max(minimum, int(need) + 2))
    except (tk.TclError, ValueError) as e:
        debug(f"larghezza tasti: {e}")


def fit_headings(root, tv, font=(UI_FONT, 10, "bold")):
    """Intestazioni intere anche nelle lingue con parole lunghe: lo spazio lo cede la colonna piu' larga."""
    try:
        measure = tkfont.Font(root=root, font=font).measure
        columns = list(tv.cget("columns"))
        widths = {c: int(tv.column(c, "width")) for c in columns}
        extra = 0
        for c in columns:
            need = measure(tv.heading(c, "text")) + 20
            if widths[c] > 20 and need > widths[c]:
                extra += need - widths[c]
                widths[c] = need
                tv.column(c, width=need)
        if extra:
            widest = max(columns, key=widths.get)
            tv.column(widest, width=max(150, widths[widest] - extra))
    except (tk.TclError, ValueError) as e:
        debug(f"larghezza colonne: {e}")


def wrap_text(root, text, width, font=(UI_FONT, 10)):
    """Spezza una frase in righe che stanno in width punti: le tabelle non vanno a capo da sole."""
    try:
        measure = tkfont.Font(root=root, font=font).measure
        # cinese e giapponese non hanno spazi: si va a capo dopo qualsiasi carattere
        parts = re.findall(r"[\u3000-\u9fff\uff00-\uffef]|[^\s\u3000-\u9fff\uff00-\uffef]+\s*|\s+", text)
        lines, line = [], ""
        for part in parts:
            if line and part not in "。、，．：；！？）」" and measure((line + part).rstrip()) > width:
                lines.append(line.rstrip())
                line = ""
            line += part
        if line.strip():
            lines.append(line.rstrip())
        return lines or [text]
    except (tk.TclError, ValueError) as e:
        debug(f"a capo: {e}")
        return [text]


DEBUG_LIMIT = 3 * 1024 * 1024
_debug_lock = threading.Lock()


# nomi utente che sono parole comuni: tolti solo dai percorsi, altrimenti si rovinerebbe tutto il testo
COMMON_USERS = {"admin", "administrator", "amministratore", "user", "utente", "users", "public", "default",
                "owner", "home", "root", "windows", "system", "test"}


def private(text):
    """Toglie il nome utente dai percorsi e da dove compare, cosi' il registro si puo' condividere."""
    text = re.sub(re.escape(str(Path.home())), "~", text, flags=re.I)
    # anche le altre forme: nome breve, barre doppie nei messaggi di errore, altri utenti del computer
    text = re.sub(r"([a-z]:[\\/]{1,2}Users[\\/]{1,2})(?!(?:Public|Default|All Users)[\\/])[^\\/:*?\"<>|\r\n]+(?=[\\/])",
                  r"\1~", text, flags=re.I)
    if os.name != "nt":
        text = re.sub(r"(/(?:home|Users)/)(?!(?:Shared|Public|Default|All Users)/)[^/\s\"'<>|:*?~]+(?=/)", r"\1~", text)
    # il nome puo' stare anche dentro altri nomi, es. la cartella lwjgl_nome creata da un gioco
    for name in {Path.home().name, os.environ.get("USERNAME", "")}:
        if len(name) >= 3 and name.lower() not in COMMON_USERS:
            text = re.sub(rf"(?<![^\W_]){re.escape(name)}(?![^\W_])", "~", text, flags=re.I)
    return text


def debug(text):
    """Registro di tutto cio' che fa il programma (debug.log), utile per trovare i problemi."""
    try:
        with _debug_lock:
            APP_DIR.mkdir(parents=True, exist_ok=True)
            path = APP_DIR / "debug.log"
            if path.exists() and path.stat().st_size > DEBUG_LIMIT:
                os.replace(path, APP_DIR / "debug.vecchio.log")
            with open(path, "a", encoding="utf-8", errors="replace") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + private(text) + "\n")
    except Exception:
        pass


def new_log_for_new_version():
    marker = APP_DIR / "versione_registro.txt"
    try:
        if not marker.exists() or marker.read_text(encoding="utf-8") != APP_VERSION:
            APP_DIR.mkdir(parents=True, exist_ok=True)
            if (APP_DIR / "debug.log").exists():
                os.replace(APP_DIR / "debug.log", APP_DIR / "debug.vecchio.log")
            marker.write_text(APP_VERSION, encoding="utf-8")
    except OSError:
        pass


def install_error_hooks():
    """Ogni errore imprevisto finisce nel registro."""
    def hook(kind, value, tb):
        debug("ERRORE IMPREVISTO: " + "".join(traceback.format_exception(kind, value, tb)))
    sys.excepthook = hook
    threading.excepthook = lambda a: hook(a.exc_type, a.exc_value, a.exc_traceback)


def tail(path, lines):
    try:
        data = path.read_bytes()
    except OSError:
        return []
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(encoding, errors="replace").splitlines()[-lines:]


def exclusion_state():
    """Cosa ha fatto l'installazione: "si" se la protezione di Windows non ricontrolla i file letti dal motore."""
    try:
        return BASE_FILE.with_name("esclusione.txt").read_text(encoding="utf-8-sig", errors="replace").strip()
    except OSError:
        return ""


def realtime_protection():
    """Cosa dice il Centro sicurezza di Windows dell'antivirus in tempo reale: "attiva", "problema" o "" (non si sa)."""
    try:
        import ctypes
        health = ctypes.c_int(-1)
        result = ctypes.windll.wscapi.WscGetSecurityProviderHealth(0x4, ctypes.byref(health))  # 0x4 = antivirus
    except (AttributeError, OSError):
        return ""
    if result != 0:  # il Centro sicurezza non risponde: la sua risposta non vale
        return ""
    return {0: "attiva", 2: "problema", 3: "problema"}.get(health.value, "")


def exclusion_needed(state):
    """False se la protezione di Windows non gira: allora non c'e' nessun doppio controllo da togliere."""
    return bool(state) and state != "assente" and "0x800106ba" not in state.lower()


# ----------------------------------------------------------------- dati del computer per le segnalazioni
# Che computer e' e che programmi ha: serve a capire su quali macchine nascono i problemi. Niente nomi,
# numeri di serie o indirizzi; il nome utente viene tolto anche da qui.
PROGRAMS_MAX = 3500  # caratteri dell'elenco dei programmi in una segnalazione
DISPLAY_CLASS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


def text_of(path):
    """Il contenuto di un piccolo file di testo del sistema; "" se non c'e'."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def output_of(args, timeout=30):
    """Cosa stampa un comando del sistema; "" se non c'e' o non risponde."""
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
        return r.stdout.decode("utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def registry_read(sub, names):
    """Alcuni valori di una chiave del registro di tutto il computer; {} se non c'e' (o non e' Windows)."""
    out = {}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            for name in names:
                try:
                    out[name] = winreg.QueryValueEx(k, name)[0]
                except OSError:
                    pass
    except (ImportError, OSError):
        pass
    return out


def system_name():
    if os.name == "nt":
        v = registry_read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                          ("ProductName", "DisplayVersion", "CurrentBuild"))
        name, build = v.get("ProductName") or "Windows", str(v.get("CurrentBuild", ""))
        if build.isdigit() and int(build) >= 22000:
            name = name.replace("Windows 10", "Windows 11")  # il registro di Windows 11 dice ancora 10
        return " ".join(f"{name} {v.get('DisplayVersion', '')} (build {build or '?'})".split())
    if sys.platform == "darwin":
        return f"macOS {platform.mac_ver()[0]}"
    found = re.search(r'^PRETTY_NAME="?([^"\n]+)', text_of("/etc/os-release"), re.M)
    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "")
    return f"{found[1] if found else 'Linux'} (kernel {platform.release()})" + (f", {desktop}" if desktop else "")


def cpu_name():
    name = ""
    if os.name == "nt":
        name = registry_read(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                             ("ProcessorNameString",)).get("ProcessorNameString", "")
    elif sys.platform == "darwin":
        name = output_of(["sysctl", "-n", "machdep.cpu.brand_string"])
    else:
        found = re.search(r"^(?:model name|Model|Hardware)\s*:\s*(.+)$", text_of("/proc/cpuinfo"), re.M)
        name = found[1] if found else text_of("/proc/device-tree/model").replace("\0", "")
    return " ".join((name or platform.processor() or platform.machine() or "?").split())[:100]


def gpu_names():
    names = []
    if os.name == "nt":
        names = [registry_read(DISPLAY_CLASS + "\\%04d" % i, ("DriverDesc",)).get("DriverDesc", "")
                 for i in range(16)]
    elif sys.platform == "darwin":
        names = re.findall(r"Chipset Model:\s*(.+)", output_of(["system_profiler", "SPDisplaysDataType"]))
    else:
        names = [line.split(":", 2)[-1] for line in output_of(["lspci"]).splitlines()
                 if re.search(r"VGA compatible|3D controller|Display controller", line)]
        if not names:  # senza quel comando: almeno il produttore
            makers = {"0x10de": "NVIDIA", "0x1002": "AMD", "0x8086": "Intel", "0x14e4": "Broadcom"}
            for device in Path("/sys/bus/pci/devices").glob("*"):
                if text_of(device / "class").startswith("0x03"):
                    vendor = text_of(device / "vendor").strip()
                    names.append(f"{makers.get(vendor, vendor)} {text_of(device / 'device').strip()}")
    names = [" ".join(str(n).split())[:100] for n in names if n]
    return ", ".join(dict.fromkeys(n for n in names if n)) or "non rilevata"


def windows_programs():
    import winreg
    found = []
    for hive, view in ((winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
                       (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY), (winreg.HKEY_CURRENT_USER, 0)):
        try:
            root = winreg.OpenKey(hive, UNINSTALL_KEY, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                values = {}
                try:
                    with winreg.OpenKey(root, winreg.EnumKey(root, i), 0, winreg.KEY_READ | view) as k:
                        for name in ("DisplayName", "DisplayVersion", "SystemComponent", "ParentKeyName",
                                     "ReleaseType"):
                            try:
                                values[name] = winreg.QueryValueEx(k, name)[0]
                            except OSError:
                                pass
                except OSError:
                    continue
                if values.get("SystemComponent") != 1 and not values.get("ParentKeyName") \
                        and not values.get("ReleaseType"):  # via aggiornamenti e parti di sistema
                    found.append((values.get("DisplayName"), values.get("DisplayVersion")))
    return found


def mac_programs():
    import plistlib
    found = []
    for folder in (Path("/Applications"), Path.home() / "Applications"):
        for app in [*folder.glob("*.app"), *folder.glob("*/*.app")]:
            try:
                info = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
            except Exception:
                info = {}
            found.append((app.stem, info.get("CFBundleShortVersionString")))
    return found


def linux_programs():
    """I programmi con una voce nel menu (anche quelli installati come pacchetti isolati)."""
    found = []
    for folder in ("/usr/share/applications", "/usr/local/share/applications", "~/.local/share/applications",
                   "/var/lib/flatpak/exports/share/applications", "~/.local/share/flatpak/exports/share/applications",
                   "/var/lib/snapd/desktop/applications"):
        for entry in Path(folder).expanduser().glob("*.desktop"):
            section = text_of(entry).split("[Desktop Entry]", 1)[-1].split("\n[", 1)[0]
            name = re.search(r"^Name\s*=\s*(.+)$", section, re.M)
            if name and not re.search(r"^(NoDisplay|Hidden)\s*=\s*true", section, re.M | re.I):
                found.append((name[1], None))
    return found


def installed_programs():
    """Nome e versione dei programmi installati, in ordine alfabetico e senza il nome utente."""
    try:
        found = (windows_programs() if os.name == "nt" else mac_programs() if sys.platform == "darwin"
                 else linux_programs())
    except Exception as e:
        debug(f"elenco dei programmi non letto: {e!r}")
        return []
    names = {}
    for name, version in found:
        name = " ".join(str(name or "").split())[:80]
        if name:
            names.setdefault(name, " ".join(str(version or "").split())[:30])
    return [private(f"{name} {version}".strip()) for name, version in sorted(names.items(),
                                                                              key=lambda kv: kv[0].lower())]


def computer_report():
    """La parte "COMPUTER" di una segnalazione."""
    programs = installed_programs()
    listed, used = [], 0
    for name in programs:
        used += len(name) + 2
        if used > PROGRAMS_MAX:
            break
        listed.append(name)
    more = f" ... e altri {len(programs) - len(listed)}" if len(listed) < len(programs) else ""
    return ["=== COMPUTER ===",
            f"sistema: {system_name()} | {platform.machine()} | programma a "
            f"{'64' if sys.maxsize > 2 ** 32 else '32'} bit",
            f"processore: {cpu_name()} ({os.cpu_count()} thread)",
            f"memoria: {total_ram_gb():.0f} GB",
            f"scheda video: {gpu_names()}",
            f"programmi installati ({len(programs)}): {'; '.join(listed)}{more}"]


def system_summary():
    return (f"Mio Antivirus {APP_VERSION} | {platform.platform()} | Python {platform.python_version()} | "
            f"processori {os.cpu_count()} | RAM {total_ram_gb():.0f} GB | "
            f"motore: {'si' if find_clam_tool('clamd') else 'NO'} | scansione classica: "
            f"{'si' if find_clam_tool('clamscan') else 'NO'} | aggiornamento: "
            f"{'si' if find_clam_tool('freshclam') else 'NO'} | secondo motore: "
            f"{'si' if importlib.util.find_spec('yara_x') else 'NO'}"
            f"{'' if rules_current() else ' (senza regole)'} | terzo motore: "
            f"{'si' if ai_model_ready() else 'NO'} | "
            + (f"esclusione del motore in Windows: "
               f"{(exclusion_state() or 'non impostata') if exclusion_state() != 'assente' else 'non serve'} | "
               f"protezione in tempo reale secondo Windows: {realtime_protection() or 'non si sa'} | "
               if os.name == "nt" else "")
            + f"aggiornamento del programma: {'attivo' if UPDATE_CONF.exists() else 'non configurato'}")


def last_scan_summary():
    """Riepilogo dell'ultima scansione, anche se fatta con la versione precedente."""
    lines = tail(APP_DIR / "debug.vecchio.log", 20000) + tail(APP_DIR / "debug.log", 20000)
    starts = [i for i, l in enumerate(lines) if "--- SCANSIONE" in l]
    ends = [i for i, l in enumerate(lines) if "--- Scansione completata" in l]
    if not starts:
        return ["nessuna"]
    done = [i for i in starts if any(e > i for e in ends)]
    start = done[-1] if done else starts[-1]
    end = next((e for e in ends if e > start), len(lines) - 1)
    block = lines[start:end + 1]
    keep = ("--- SCANSIONE", "--- File controllati", "Tempi:", "Archivi", "Attenzione", "rallentato", "[scansione]    ",
            "dalla firma", "Secondo motore:", "Terzo motore:",
            "File non controllati", "Falsi allarmi", "--- Scansione completata", "[quarantena]", "ERRORE FILE")
    picked = [l[:400] for l in block if any(k in l for k in keep) and "motivo:" not in l]
    errors = [l for l in picked if "ERRORE FILE" in l]
    out = [l for l in picked if "ERRORE FILE" not in l][:70] + errors[:8]
    counts = {}
    for l in block:
        m = re.search(r"TROVATO \[(.+?)\] .*?  ->  (.+?)  \[(.+?)\]", l)
        if m:
            name = re.sub(r"Impronta nota: .*", "impronta negli elenchi", m.group(2))
            counts[(m.group(1), name, m.group(3))] = counts.get((m.group(1), name, m.group(3)), 0) + 1
    if counts:
        out.append("Segnalazioni raggruppate:")
        out += [f"  {n} x {src} | {name} | {state}" for (src, name, state), n in
                sorted(counts.items(), key=lambda kv: -kv[1])[:30]]
    if not done:
        out.append("(la scansione non risulta terminata)")
    return out


def support_report(limit=28000, clean=lambda text: text):
    """Testo da incollare in chat: sistema, ultime operazioni, avvisi del motore e dell'installazione."""
    engine = [l for l in tail(APP_DIR / "motore.log", 400) if "ERROR" in l or "WARNING" in l][-25:]
    parts = [["=== SISTEMA ===", system_summary()], computer_report(),
             ["=== AVVISI DEL MOTORE ==="] + (engine or ["nessuno"]),
             ["=== ULTIMA SCANSIONE ==="] + last_scan_summary(),
             ["=== OPERAZIONI ==="] + tail(APP_DIR / "debug.log", 400)]
    parts.insert(4, ["=== ULTIMA INSTALLAZIONE ==="] + tail(APP_DIR / "installazione.log", 15))
    head = "\n".join(clean(private("\n".join(p))) for p in parts[:5])
    body = clean(private("\n".join(parts[5][1:])))
    return head + "\n" + "=== OPERAZIONI (le piu' recenti) ===\n" + body[-max(2000, limit - len(head)):]


# "Invia segnalazione": quello che si invia arriva al creatore come risposta a un suo modulo online.
# Nel programma non c'e' nessuna chiave: per inviare basta l'indirizzo del modulo.
REPORT_FORM = "https://docs.google.com/forms/d/e/1FAIpQLSdmXSUcWeNIFtoVGUzAl8qiuuDzDwquixorU835KHsBsQ4-eA/"
REPORT_LOG_MAX = 26000  # con il messaggio si resta sotto il limite di una risposta del modulo (circa 32000)


REPORT_CLOSE_SECONDS = 10  # dopo l'invio la finestra si chiude da sola
REPORT_NOTICE = ("Per migliorarsi, risolvere i problemi e restare aggiornato, Mio Antivirus invia al creatore, senza "
                 "il tuo nome e senza file: il registro una volta al giorno (senza i nomi dei tuoi documenti), "
                 "l'impronta dei file sospetti e i dati del computer (sistema, processore, memoria, scheda video e "
                 "programmi installati). Premi Accetto per attivare l'invio.")
PRIVACY_VERSION = 2  # se cambia quello che si invia, il numero sale e l'informativa ricompare


def consent_given(cfg):
    """True dopo il tasto "Accetto" dell'informativa: solo allora qualcosa parte da solo."""
    try:
        return int(cfg.get("privacy_ok", 0)) >= PRIVACY_VERSION
    except (TypeError, ValueError, AttributeError):
        return False


class ReportError(Exception):
    """Il motivo, in parole semplici, per cui una segnalazione non e' partita."""


def report_log(clean=lambda text: text):
    """Il registro cosi' come parte con una segnalazione: e' lo stesso testo mostrato prima di inviare."""
    text = support_report(limit=REPORT_LOG_MAX - 100, clean=clean)
    if len(text) > REPORT_LOG_MAX:  # restano l'inizio (sistema, ultima scansione) e le operazioni piu' recenti
        text = text[:REPORT_LOG_MAX * 2 // 5] + "\n[...]\n" + text[-(REPORT_LOG_MAX * 3 // 5 - 10):]
    return text


def report_message(problem, log):
    """Testo di una segnalazione: quello che ha scritto la persona, poi il registro."""
    problem = private(problem.strip())[:3000] or "(nessuna descrizione)"
    return f"=== SEGNALAZIONE ===\n{problem}\n\n{log}"


def report_field(page):
    """Dalla pagina del modulo: (codice della domanda di testo, tipo: 0 riga singola, 1 paragrafo)."""
    match = re.search(r"FB_PUBLIC_LOAD_DATA_\s*=\s*(\[.*?\])\s*;\s*</script>", page, re.S)
    if match:
        try:
            for item in json.loads(match.group(1))[1][1]:
                if item[3] in (0, 1):
                    return int(item[4][0][0]), item[3]
        except (ValueError, TypeError, IndexError, KeyError):
            pass
    match = re.search(r"\[\[(\d{4,12}),null,(?:0|1|true|false)\b", page)  # struttura diversa: cerco il campo
    if match:
        return int(match.group(1)), 1
    raise ReportError("il modulo delle segnalazioni non ha una domanda di testo")


def send_report(text, form=None):
    """Compila il modulo delle segnalazioni. Se non riesce solleva ReportError."""
    form = form or REPORT_FORM
    headers = {"User-Agent": UA}
    closed = "al momento le segnalazioni sono chiuse"
    try:
        with urllib.request.urlopen(urllib.request.Request(form + "viewform", headers=headers), timeout=30) as r:
            page, address = r.read().decode("utf-8", "replace"), r.geturl()
        if "closedform" in address or "accounts.google.com" in address:
            raise ReportError(closed)
        field, kind = report_field(page)
        token = re.search(r'name="fbzx"\s+value="(-?\d+)"', page)
        extra = {"fvv": "1", "pageHistory": "0", "fbzx": token.group(1)} if token else {}
        one_line = " | ".join(text.splitlines())  # se la domanda fosse a riga singola
        tries = [one_line] if kind == 0 else [text, one_line]
        for n, body in enumerate(tries):
            data = urllib.parse.urlencode(dict(extra, **{f"entry.{field}": body})).encode()
            request = urllib.request.Request(form + "formResponse", data=data, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=60) as r:
                    address = r.geturl()
                break
            except urllib.error.HTTPError as e:
                if e.code != 400 or n == len(tries) - 1:
                    raise
        if "closedform" in address or not urllib.parse.urlsplit(address).path.endswith("/formResponse"):
            raise ReportError(closed)
    except ReportError:
        raise
    except urllib.error.HTTPError as e:
        raise ReportError(f"il servizio ha risposto con l'errore {e.code}") from e
    except Exception as e:
        raise ReportError("controlla la connessione a internet") from e


def fmt_time(sec):
    if sec is None:
        return "calcolo..."
    sec = int(max(0, sec))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m"
    if m:
        return f"{m}m {s:02d}s"
    return f"{s}s"


def write_atomic(path, data):
    """Scrive in un file provvisorio e poi lo sostituisce: se il programma viene chiuso a meta'
    (per esempio da un'installazione) resta intero il file di prima."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")
    try:
        if isinstance(data, bytes):
            temp.write_bytes(data)
        else:
            temp.write_text(data, encoding="utf-8")
        for attempt in range(20):
            try:
                os.replace(temp, path)
                return
            except PermissionError:  # qualcuno lo sta leggendo proprio ora
                if attempt == 19:
                    raise
                time.sleep(0.05)
    finally:
        try:
            temp.unlink()
        except OSError:
            pass


def clean_path(text):
    """Percorso scritto, incollato o scelto dall'utente, nella forma normale di Windows."""
    p = str(text).strip().strip('"').strip()
    if not p:
        return ""
    if len(p) == 2 and p[1] == ":":
        p += "\\"
    return os.path.normpath(p)


def command_path(arg):
    """Percorso passato dal tasto destro. Per un'unita' Windows scrive "E:\\" tra virgolette e al
    programma arriva E:" : va rimessa la barra al posto delle virgolette."""
    if arg.endswith('"'):
        arg = arg[:-1] + "\\"
    return os.path.abspath(clean_path(arg))


# I controlli automatici: non si possono spegnere
ALWAYS_ON = ("auto_download", "auto_programs", "auto_startup", "auto_ext", "auto_usb", "auto_weekly", "auto_guard",
             "auto_defense")


def load_config():
    APP_DIR.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        saved = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        for k, v in saved.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    except Exception:
        pass
    # i controlli automatici sono sempre accesi: chi ne aveva spento qualcuno con una versione precedente li ritrova
    spenti = [k for k in ALWAYS_ON if not cfg.get(k, True)]
    cfg.update(dict.fromkeys(ALWAYS_ON, True))
    # cancella le chiavi salvate da versioni precedenti: il programma non ne usa piu'
    old = [k for k in ("vt_api_key", "abuse_auth_key", "md_api_key", "vt_enabled", "vt_limit",
                       "keys_asked", "feeds_enabled", "auto_quarantine", "auto_online") if k in cfg]
    for k in old:
        del cfg[k]
    if old or spenti:
        try:
            save_config(cfg)
            (APP_DIR / "cache_online.json").unlink()
        except OSError:
            pass
    return cfg


_config_lock = threading.Lock()


def save_config(cfg):
    with _config_lock:
        snapshot = json.loads(json.dumps(cfg))  # copia coerente anche se un'altra parte la sta cambiando
        write_atomic(CONFIG_FILE, json.dumps(snapshot, indent=2))
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except Exception:
        pass


# ----------------------------------------------------------------- ClamAV
def find_clam_tool(name):
    exe = name + (".exe" if os.name == "nt" else "")
    found = shutil.which(name)
    if found:
        return found
    candidates = []
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                     os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
            candidates.append(os.path.join(base, "ClamAV", exe))
    else:
        candidates += [f"{folder}/{name}" for folder in
                       ("/usr/local/clamav/bin", "/usr/local/clamav/sbin", "/opt/homebrew/bin", "/opt/homebrew/sbin",
                        "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin")]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


# ----------------------------------------------------------------- scansione rapida
DEFAULT_SCAN_PATH = (os.environ.get("SystemDrive", "C:") + "\\") if os.name == "nt" else "/"
SCRIPT_EXT_RE = r"(.+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|scr|com|msi|lnk|cpl))"


def exe_from_command(cmd):
    """Estrae il percorso del programma da una riga di comando (es. voci Run del registro)."""
    cmd = os.path.expandvars(str(cmd).strip())
    if os.name != "nt":
        parts = split_command(cmd)
        return parts[0] if parts else ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    m = re.match(SCRIPT_EXT_RE, cmd, re.I)
    return m.group(1) if m else cmd.split(" ")[0]


def autorun_files():
    """Programmi che si avviano da soli con il computer (su Windows le chiavi Run/RunOnce del registro)."""
    out = []
    if os.name != "nt":
        for item in unix_autostart():
            out += command_files(item["command"])
        return list(dict.fromkeys(out))
    try:
        import winreg
    except ImportError:
        return out
    run = r"Software\Microsoft\Windows\CurrentVersion\Run"
    once = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    keys = [(winreg.HKEY_CURRENT_USER, run), (winreg.HKEY_CURRENT_USER, once),
            (winreg.HKEY_LOCAL_MACHINE, run), (winreg.HKEY_LOCAL_MACHINE, once),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]
    for hive, sub in keys:
        try:
            k = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    _, val, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                path = exe_from_command(val)
                if path and os.path.isfile(path):
                    out.append(path)
    return out


def running_process_files():
    """Eseguibili dei programmi in esecuzione adesso."""
    return [p for p in dict.fromkeys(running_exes().values()) if os.path.isfile(p)]


def quick_scan_targets():
    """Le zone piu' a rischio: download, desktop, cartelle temporanee, avvio automatico,
    programmi in esecuzione. Ritorna (cartelle, file singoli)."""
    home = Path.home()
    if os.name == "nt":
        env = os.environ.get
        sysroot = env("SystemRoot", r"C:\Windows")
        appdata = env("APPDATA", str(home / "AppData" / "Roaming"))
        local = env("LOCALAPPDATA", str(home / "AppData" / "Local"))
        progdata = env("ProgramData", r"C:\ProgramData")
        public = env("PUBLIC", r"C:\Users\Public")
        dirs = [home / "Downloads", home / "Desktop", Path(local) / "Temp", Path(sysroot) / "Temp",
                Path(appdata), Path(progdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp",
                Path(public)]
    else:
        dirs = [user_dir("DOWNLOAD", "Downloads"), user_dir("DESKTOP", "Desktop"), Path("/tmp"), Path("/var/tmp"),
                xdg_config() / "autostart", xdg_config() / "systemd" / "user", home / ".local" / "bin",
                home / "Library" / "LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
    kept = []  # niente cartelle dentro altre cartelle gia' incluse (evita doppie scansioni)
    for d in sorted((str(d) for d in dirs if d.is_dir()), key=len):
        n = os.path.normcase(os.path.abspath(d)) + os.sep
        if not any(n.startswith(k) for _, k in kept):
            kept.append((d, n))
    dirs = [d for d, _ in kept]
    norm = [n for _, n in kept]
    files, seen = [], set()
    for f in autorun_files() + running_process_files():
        key = os.path.normcase(os.path.abspath(f))
        if key in seen or any(key.startswith(n) for n in norm):
            continue  # gia' coperto da una cartella o gia' in elenco
        seen.add(key)
        files.append(f)
    return dirs, files


def iter_files(dirs, files):
    for f in files:
        yield f
    for d in dirs:
        if os.path.isfile(d):
            yield d
            continue
        app_norm = os.path.normcase(os.path.abspath(APP_DIR))
        for root, subdirs, names in os.walk(d):
            subdirs[:] = [x for x in subdirs
                          if os.path.normcase(os.path.abspath(os.path.join(root, x))) != app_norm]
            for name in names:
                yield os.path.join(root, name)


RISKY_PARTS = ("\\downloads\\", "\\appdata\\", "\\temp\\", "\\desktop\\", "\\public\\", "\\programdata\\",
               "/downloads/", "/tmp/", "/desktop/")


def ci_regex(text):
    """Espressione regolare che ignora maiuscole/minuscole, senza usare opzioni speciali."""
    return "".join(f"[{c.lower()}{c.upper()}]" if c.isalpha() else re.escape(c) for c in text)


def clam_exclude_args():
    """Opzioni per non far perdere tempo a ClamAV su file che non servono."""
    exts = "|".join(ci_regex(e[1:]) for e in sorted(SKIP_EXT))
    args = ["--max-filesize=100M", "--exclude=\\.(" + exts + ")$",
            "--exclude-dir=" + re.escape(str(APP_DIR))]
    if os.name == "nt":
        wsxs = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "WinSxS")
        args.append("--exclude-dir=" + ci_regex(wsxs))
    else:
        args += ["--exclude-dir=^/proc", "--exclude-dir=^/sys", "--exclude-dir=^/dev"]
    return args


def is_skipped_dir(norm):
    """Cartelle che la scansione non attraversa: archivio componenti di Windows, cestino, ecc."""
    if os.path.basename(norm) in ("$recycle.bin", "system volume information"):
        return True
    if os.name == "nt":
        wsxs = os.path.normcase(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "WinSxS"))
        return norm == wsxs
    if MAC:
        return norm in ("/dev", "/Volumes", "/System/Volumes", "/private/var/vm", "/cores")
    return norm in ("/proc", "/sys", "/dev", "/run", "/mnt", "/media", "/snap")


def iter_entries(dirs, files, cloud=None):
    """Come iter_files ma ritorna (percorso, dimensione) senza leggere i file. I file che stanno solo
    nel cloud si saltano (leggerli li scaricherebbe tutti sul computer) e finiscono in `cloud`."""
    app_norm = os.path.normcase(os.path.abspath(APP_DIR))
    for f in files:
        try:
            yield f, os.path.getsize(f)
        except OSError:
            continue
    stack = []
    for d in dirs:
        if os.path.isfile(d):
            try:
                yield d, os.path.getsize(d)
            except OSError:
                pass
        else:
            stack.append(d)
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            n = os.path.normcase(os.path.abspath(e.path))
                            if n != app_norm and not is_skipped_dir(n):
                                stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            info = e.stat(follow_symlinks=False)
                            if getattr(info, "st_file_attributes", 0) & CLOUD_ONLY:
                                if cloud is not None:
                                    cloud.append(e.path)
                                continue
                            yield e.path, info.st_size
                    except OSError:
                        continue
        except OSError:
            continue


def risk_rank(path):
    """0 = posizione tipicamente a rischio (da controllare per prima su VirusTotal)."""
    p = path.lower()
    return 0 if any(part in p for part in RISKY_PARTS) else 1


# ----------------------------------------------------------------- elenchi hash
def custom_feeds(cfg):
    urls = [u.strip() for u in cfg.get("custom_urls", "").splitlines()
            if u.strip().lower().startswith(("http://", "https://"))]
    out = []
    for i, u in enumerate(urls, 1):
        host = urllib.parse.urlparse(u).netloc
        out.append(dict(id=f"custom_{i}", name=f"Personalizzato: {host}", needs_key=False,
                        merge=False, url=u))
    return out


def local_feeds():
    """Elenchi importati a mano da file (FEEDS_DIR/local_*.txt)."""
    out = []
    if FEEDS_DIR.exists():
        for p in sorted(FEEDS_DIR.glob("local_*.txt")):
            out.append(dict(id=p.stem, name=f"Importato: {p.stem[6:]}", needs_key=False,
                            merge=False, url=None))
    return out


def feed_path(fid):
    return FEEDS_DIR / f"{fid}.txt"


def load_set(fid):
    s = set()
    p = feed_path(fid)
    if p.exists():
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip().lower()
                if len(line) in (32, 40, 64) and line not in TRIVIAL_HASHES:
                    s.add(line)
    return s


def extract_hashes(data):
    """Estrae gli hash da testo, CSV o zip (bytes). Salta i commenti: contengono solo esempi."""
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            text = "\n".join(z.read(n).decode("utf-8", errors="ignore") for n in z.namelist())
    else:
        text = data.decode("utf-8", errors="ignore")
    out = set()
    lead = re.compile(r'^"?([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})"?(?:[;,\s]|$)')
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = lead.match(line)
        found_ = [m.group(1)] if m else HASH_RE.findall(line)  # riga "hash;commento" oppure riga CSV
        for h in found_:
            h = h.lower()
            if h not in TRIVIAL_HASHES:
                out.add(h)
    return out


def download_url(url, auth_key, pcb, stop_event, known=None, version=None):
    """Scarica e chiama pcb(scaricati, totale, velocita', eta) durante il download.
    known: etichette dell'ultima volta (il sito puo' rispondere "invariato"); version riceve quelle nuove."""
    headers = {"User-Agent": UA}
    if known and known.get("etag"):
        headers["If-None-Match"] = known["etag"]
    if known and known.get("modified"):
        headers["If-Modified-Since"] = known["modified"]
    req = urllib.request.Request(url, headers=headers)
    seen = [url]  # per il registro: a quale indirizzo ci si e' fermati, anche dopo un rimando

    class Follow(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, r, fp, code, msg, hdrs, newurl):
            seen.append(newurl)
            return super().redirect_request(r, fp, code, msg, hdrs, newurl)
    try:
        response = urllib.request.build_opener(Follow).open(req, timeout=60)
    except urllib.error.URLError as e:
        e.host = urllib.parse.urlsplit(seen[-1]).hostname
        raise
    with response as resp:
        if version is not None:
            version.update(etag=resp.headers.get("ETag"), modified=resp.headers.get("Last-Modified"))
        total = int(resp.headers.get("Content-Length") or 0)
        chunks, done, t0, last = [], 0, time.time(), 0.0
        while True:
            if stop_event.is_set():
                raise RuntimeError("Interrotto.")
            chunk = resp.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            done += len(chunk)
            now = time.time()
            if now - last > 0.2:
                last = now
                speed = done / max(now - t0, 0.001)
                eta = (total - done) / speed if total and speed > 0 else None
                pcb(done, total, speed, eta)
        pcb(done, total, done / max(time.time() - t0, 0.001), 0)
    data = b"".join(chunks)
    if version is not None:
        version["sha"] = hashlib.sha256(data).hexdigest()
    return data


VERSIONS_FILE = APP_DIR / "versioni_scaricate.json"  # cosa c'era in rete l'ultima volta
_versions_lock = threading.Lock()


def versions_load():
    try:
        return json.loads(VERSIONS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def version_save(url, version):
    try:
        with _versions_lock:
            write_atomic(VERSIONS_FILE, json.dumps(dict(versions_load(), **{url: version})))
    except (OSError, ValueError) as e:
        debug(f"versioni scaricate: {e}")


def fetch_changed(url, have_copy, pcb, stop_event):
    """Scarica url solo se e' cambiato dall'ultima volta: (dati, etichette), con dati None se e' uguale.
    Le etichette vanno salvate con version_save solo dopo aver installato i dati."""
    known = versions_load().get(url, {}) if have_copy else {}
    version = {}
    try:
        data = download_url(url, None, pcb, stop_event, known, version)
    except urllib.error.HTTPError as e:
        if e.code == 304 and known:
            return None, known
        raise
    if known.get("sha") == version.get("sha"):
        version_save(url, version)
        return None, version
    return data, version


def fetch_patient(url, have_copy, pcb, stop_event, waiting, pauses=(5, 15, 30)):
    """Come fetch_changed, ma se la rete non risponde aspetta un attimo e riprova."""
    for attempt in range(len(pauses) + 1):
        try:
            return fetch_changed(url, have_copy, pcb, stop_event)
        except urllib.error.HTTPError:
            raise  # il sito ha risposto: riprovare subito non serve
        except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
            if attempt == len(pauses) or stop_event.is_set():
                raise
            debug(f"rete, tentativo {attempt + 1}: {e!r} ({getattr(e, 'host', '?')})")
            waiting()
            if stop_event.wait(pauses[attempt]):
                raise


def update_feed(feed, auth_key, pcb, stop_event):
    """Quanti hash ha l'elenco dopo l'aggiornamento, oppure None se in rete non e' cambiato."""
    data, version = fetch_changed(feed["url"], feed_path(feed["id"]).exists(), pcb, stop_event)
    if data is None:
        return None
    new = extract_hashes(data)
    if not new:
        raise RuntimeError("nessun dato valido trovato (formato inatteso o chiave mancante?)")
    merged = (load_set(feed["id"]) | new) if feed["merge"] else new
    write_atomic(feed_path(feed["id"]), "\n".join(sorted(merged)))
    version_save(feed["url"], version)
    return len(merged)


# ----------------------------------------------------------------- hashing / VT
def hash_file(path):
    """Calcola MD5, SHA-1 e SHA-256 in una sola lettura. Ritorna (md5, sha1, sha256)."""
    m, s1, s256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            m.update(chunk)
            s1.update(chunk)
            s256.update(chunk)
    return m.hexdigest(), s1.hexdigest(), s256.hexdigest()


def blocked_by_windows(path):
    """True se Windows non lascia leggere il file perche' la sua protezione ci ha trovato un virus."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.CreateFileW(str(path), 0x80000000, 7, None, 3, 0, None)  # solo lettura, senza blocchi
        if handle != wintypes.HANDLE(-1).value:
            kernel32.CloseHandle(handle)
            return False
        return ctypes.get_last_error() in (225, 226)  # "contiene un virus", "eliminato perche' infetto"
    except (AttributeError, OSError, ValueError):
        return False


# ----------------------------------------------------------------- file approvati dall'utente
ALLOW_FILE = APP_DIR / "approvati.txt"
_allow_cache = {"mtime": None, "set": set()}


def allow_load():
    try:
        m = ALLOW_FILE.stat().st_mtime
    except OSError:
        return set()
    if _allow_cache["mtime"] != m:
        try:
            _allow_cache["set"] = {l.strip().lower() for l in ALLOW_FILE.read_text(encoding="utf-8").splitlines()
                                   if l.strip()}
            _allow_cache["mtime"] = m
        except OSError:
            return set()
    return _allow_cache["set"]


def allow_add(sha):
    if sha and sha.lower() not in allow_load():
        APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(ALLOW_FILE, "a", encoding="utf-8") as f:
            f.write(sha.lower() + "\n")
        _allow_cache["mtime"] = None  # rileggo: due aggiunte di fila possono avere la stessa ora


# ----------------------------------------------------------------- elenchi verificati dal creatore
# Due elenchi di impronte firmati con la stessa chiave delle versioni: i falsi allarmi (file controllati e trovati
# puliti) e le minacce (file controllati e trovati dannosi). Si scaricano da soli, cosi' valgono per tutti senza
# pubblicare una versione nuova. La scritta in testa al messaggio firmato li distingue: uno non passa per l'altro.
SAFE_FILE = APP_DIR / "falsi_allarmi.json"
THREATS_FILE = APP_DIR / "minacce_verificate.json"
_safe_cache = {"mtime": None, "set": set()}
_threats_cache = {"mtime": None, "set": set()}


def read_safe_list(data, public_key, kind="falsi-allarmi"):
    """(numero, impronte) di un elenco firmato; ValueError se non e' fatto bene o la firma non torna."""
    j = json.loads(data)
    number, hashes = int(j["numero"]), [str(h) for h in j["sha256"]]
    message = (kind + "\n%d\n" % number + "\n".join(hashes)).encode()
    if not all(re.fullmatch("[0-9a-f]{64}", h) for h in hashes) or not signature_ok(message, j["firma"], public_key):
        raise ValueError(f"elenco {kind} con firma non valida")
    return number, hashes


def signed_set(path, kind, cache):
    """Le impronte di un elenco del creatore salvato sul computer (rilette solo se il file cambia)."""
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        return set()
    if cache["mtime"] != mtime:
        try:
            conf = json.loads(UPDATE_CONF.read_text(encoding="utf-8"))
            cache["set"] = set(read_safe_list(path.read_bytes(), conf["n"], kind)[1])
        except Exception as e:
            debug(f"[{kind}] elenco non usato: {e!r}")
            cache["set"] = set()
        cache["mtime"] = mtime
    return cache["set"]


def verified_safe():
    """Impronte che il creatore ha controllato e trovato pulite."""
    return signed_set(SAFE_FILE, "falsi-allarmi", _safe_cache)


def verified_threats():
    """Impronte che il creatore ha controllato e trovato dannose."""
    return signed_set(THREATS_FILE, "minacce-verificate", _threats_cache)


# ----------------------------------------------------------------- file gia' riconosciuti sicuri
# La 11.6 e la 11.7 chiedevano in rete a un registro dei virus: ora non piu'. Restano validi i file che allora
# erano risultati sicuri.
ONLINE_SAFE_FILE = APP_DIR / "sicuri_online.json"


def online_safe_load():
    """Le impronte dei file che le versioni precedenti avevano riconosciuto sicuri."""
    try:
        return set(json.loads(ONLINE_SAFE_FILE.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return set()


def safe_hashes():
    """Tutto cio' che non va piu' segnalato: approvato da chi usa il computer, verificato dal creatore o
    riconosciuto da una versione precedente."""
    return allow_load() | verified_safe() | online_safe_load()


def fetch_signed_list(path, kind, cache, current):
    """Scarica un elenco del creatore se ce n'e' uno piu' nuovo. Ritorna le impronte aggiunte."""
    try:
        conf = json.loads(UPDATE_CONF.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    try:
        url = conf["url"].rsplit("/", 1)[0] + "/" + path.name
        if not url.startswith("https://"):
            raise ValueError("serve un indirizzo https")
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
            data = r.read(2 * 1024 * 1024)
        number, hashes = read_safe_list(data, conf["n"], kind)
        try:
            have = read_safe_list(path.read_bytes(), conf["n"], kind)[0]
        except Exception:
            have = -1
        if number <= have:
            return set()
        before = set(current())
        write_atomic(path, data)
        cache["mtime"] = None
        return set(hashes) - before
    except Exception as e:
        debug(f"[{kind}] non scaricati: {e!r}")
        return set()


def fetch_safe_list():
    return fetch_signed_list(SAFE_FILE, "falsi-allarmi", _safe_cache, verified_safe)


def fetch_threat_list():
    return fetch_signed_list(THREATS_FILE, "minacce-verificate", _threats_cache, verified_threats)


def hash_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------- controlli contro i falsi allarmi
def signer(path):
    """"" se il file non ha una firma valida, "microsoft" o "altro" se ce l'ha (solo Windows);
    None se il controllo non e' riuscito."""
    if os.name != "nt":
        return ""
    try:
        r = run_ps("$s = Get-AuthenticodeSignature -LiteralPath $env:MIO_FILE; "
                   '"$($s.Status)|$($s.SignerCertificate.Subject)"', {"MIO_FILE": str(path)}, timeout=40)
    except Exception as e:
        debug(f"firma non controllata {path}: {e!r}")
        return None
    status, _, subject = r.strip().partition("|")
    if not status:
        return None
    if status != "Valid":
        return ""
    return "microsoft" if "O=Microsoft Corporation" in subject else "altro"


def is_signed(path):
    return bool(signer(path))


def known_good(sha):
    """True se l'impronta e' tra quelle di file noti e legittimi (catalogo pubblico)."""
    try:
        req = urllib.request.Request(f"https://hashlookup.circl.lu/lookup/sha256/{sha}",
                                     headers={"Accept": "application/json", "User-Agent": UA})
        with urllib.request.urlopen(req, timeout=8) as resp:
            j = json.loads(resp.read().decode("utf-8"))
        trust = j.get("hashlookup:trust")
        return trust is None or int(trust) >= 50
    except Exception:
        return False


# ----------------------------------------------------------------- processi di appoggio
def python_exe():
    """python.exe accanto a pythonw.exe: serve ai processi di appoggio, che parlano col programma."""
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe" and exe.with_name("python.exe").exists():
        return str(exe.with_name("python.exe"))
    return str(exe)


def helper_command(*args):
    """Comando che fa partire un processo di appoggio con questo stesso file."""
    safe = ["-P"] if sys.version_info >= (3, 11) else []  # non carica moduli dalla cartella corrente
    return [python_exe(), *safe, os.path.abspath(__file__), *args]


# ----------------------------------------------------------------- firme digitali, controllo veloce
# Si chiede a Windows se la firma di un programma e' valida, senza avviare altri programmi. Serve a non far
# lavorare i motori a vuoto, perche' il loro allarme verrebbe scartato comunque (vedi judge): sui file di
# Microsoft non serve nessuno dei due, su quelli firmati da altri non serve il secondo.
MICROSOFT_ORG = "Microsoft Corporation"
SIGNABLE = {".exe", ".dll", ".sys", ".mui", ".msi", ".msp", ".cab", ".ocx", ".cpl", ".scr", ".efi", ".drv",
                ".tlb", ".winmd", ".ax", ".mun"}
SIGN_MAX = 50 * 1024 * 1024  # oltre, il motore non legge comunque il file: calcolare la firma sarebbe solo lento
_trust = None
_trust_lock = threading.Lock()


def _windows_trust():
    """Prepara le funzioni di Windows che controllano le firme. Ritorna controlla(percorso)."""
    import ctypes
    from ctypes import wintypes as w
    P, D, H, B, S = ctypes.c_void_p, w.DWORD, w.HANDLE, w.BOOL, w.LPCWSTR

    class Guid(ctypes.Structure):
        _fields_ = [("data", ctypes.c_ubyte * 16)]

    class FileInfo(ctypes.Structure):
        _fields_ = [("cbStruct", D), ("pcwszFilePath", S), ("hFile", H), ("pgKnownSubject", P)]

    class CatalogInfo(ctypes.Structure):
        _fields_ = [("cbStruct", D), ("dwCatalogVersion", D), ("pcwszCatalogFilePath", S), ("pcwszMemberTag", S),
                    ("pcwszMemberFilePath", S), ("hMemberFile", H), ("pbCalculatedFileHash", P),
                    ("cbCalculatedFileHash", D), ("pcCatalogContext", P), ("hCatAdmin", H)]

    class TrustData(ctypes.Structure):
        _fields_ = [("cbStruct", D), ("pPolicyCallbackData", P), ("pSIPClientData", P), ("dwUIChoice", D),
                    ("fdwRevocationChecks", D), ("dwUnionChoice", D), ("pInfo", P), ("dwStateAction", D),
                    ("hWVTStateData", H), ("pwszURLReference", S), ("dwProvFlags", D), ("dwUIContext", D),
                    ("pSignatureSettings", P)]

    class ProviderCert(ctypes.Structure):
        _fields_ = [("cbStruct", D), ("pCert", P)]

    class ProviderSigner(ctypes.Structure):
        _fields_ = [("cbStruct", D), ("sftVerifyAsOf", w.FILETIME), ("csCertChain", D),
                    ("pasCertChain", ctypes.POINTER(ProviderCert))]

    class CatalogFile(ctypes.Structure):
        _fields_ = [("cbStruct", D), ("wszCatalogFile", ctypes.c_wchar * 260)]

    def declare(dll, name, result, *args):
        f = getattr(dll, name)
        f.restype, f.argtypes = result, list(args)
        return f

    wintrust, crypt32, kernel32 = ctypes.WinDLL("wintrust"), ctypes.WinDLL("crypt32"), ctypes.WinDLL("kernel32")
    G, PH, PD = ctypes.POINTER(Guid), ctypes.POINTER(H), ctypes.POINTER(D)
    verify_trust = declare(wintrust, "WinVerifyTrust", w.LONG, H, G, P)
    prov_data = declare(wintrust, "WTHelperProvDataFromStateData", P, H)
    prov_signer = declare(wintrust, "WTHelperGetProvSignerFromChain", ctypes.POINTER(ProviderSigner), P, D, B, D)
    try:  # per le firme tenute nei cataloghi di Windows (non nel file)
        acquire = declare(wintrust, "CryptCATAdminAcquireContext2", B, PH, G, S, P, D)
        calc_hash = declare(wintrust, "CryptCATAdminCalcHashFromFileHandle2", B, H, H, PD, P, D)
        enum_cat = declare(wintrust, "CryptCATAdminEnumCatalogFromHash", H, H, P, D, D, P)
        cat_info = declare(wintrust, "CryptCATCatalogInfoFromContext", B, H, ctypes.POINTER(CatalogFile), D)
        release_cat = declare(wintrust, "CryptCATAdminReleaseCatalogContext", B, H, H, D)
        release = declare(wintrust, "CryptCATAdminReleaseContext", B, H, D)
        catalogs = True
    except AttributeError:
        catalogs = False
    cert_name = declare(crypt32, "CertGetNameStringW", D, P, D, D, P, w.LPWSTR, D)
    create_file = declare(kernel32, "CreateFileW", H, S, D, D, P, D, D, H)
    seek = declare(kernel32, "SetFilePointer", D, H, w.LONG, P, D)
    close = declare(kernel32, "CloseHandle", B, H)

    def guid(text):
        return Guid((ctypes.c_ubyte * 16)(*uuid.UUID(text).bytes_le))

    action, driver = guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE"), guid("F750E6C3-38EE-11D1-85E5-00C04FC295EE")
    organization = ctypes.c_char_p(b"2.5.4.10")  # il campo "O=" del certificato

    def signer_name(state):
        data = prov_data(state)
        signer = prov_signer(data, 0, False, 0) if data else None
        if not signer or not signer.contents.csCertChain:
            return ""
        cert = signer.contents.pasCertChain[0].pCert
        if not cert:
            return ""
        name = ctypes.create_unicode_buffer(256)
        cert_name(cert, 3, 0, ctypes.cast(organization, P), name, 256)
        return name.value

    def verify(choice, info):
        data = TrustData(cbStruct=ctypes.sizeof(TrustData), dwUIChoice=2, dwUnionChoice=choice,
                         pInfo=ctypes.addressof(info), dwStateAction=1, dwProvFlags=0x1010)  # senza rete
        status = verify_trust(None, ctypes.byref(action), ctypes.byref(data))
        try:
            return signer_name(data.hWVTStateData) if status == 0 else None  # None: firma assente o non valida
        finally:
            data.dwStateAction = 2  # libera la memoria usata da Windows
            verify_trust(None, ctypes.byref(action), ctypes.byref(data))

    def in_catalogs(path):
        """Chi ha firmato il catalogo di Windows che contiene il file, o None se non ce n'e' uno valido."""
        handle = create_file(path, 0x80000000, 7, None, 3, 0x08000000, None)  # sola lettura
        if handle in (None, H(-1).value):
            return None
        best = None
        try:
            for algorithm in ("SHA256", "SHA1"):
                admin = H()
                if not acquire(ctypes.byref(admin), ctypes.byref(driver), algorithm, None, 0):
                    continue
                try:
                    size = D(0)
                    seek(handle, 0, None, 0)
                    calc_hash(admin, handle, ctypes.byref(size), None, 0)
                    if not size.value:
                        continue
                    digest = (ctypes.c_ubyte * size.value)()
                    if not calc_hash(admin, handle, ctypes.byref(size), digest, 0):
                        continue
                    found = enum_cat(admin, digest, size.value, 0, None)
                    if not found:
                        continue
                    try:
                        catalog = CatalogFile(cbStruct=ctypes.sizeof(CatalogFile))
                        if not cat_info(found, ctypes.byref(catalog), 0):
                            continue
                        member = CatalogInfo(
                            cbStruct=ctypes.sizeof(CatalogInfo), pcwszCatalogFilePath=catalog.wszCatalogFile,
                            pcwszMemberTag=bytes(digest).hex().upper(), pcwszMemberFilePath=path, hMemberFile=handle,
                            pbCalculatedFileHash=ctypes.addressof(digest), cbCalculatedFileHash=size.value,
                            hCatAdmin=admin.value)
                        seek(handle, 0, None, 0)
                        name = verify(2, member)
                        if name == MICROSOFT_ORG:
                            return name
                        best = name if best is None else best
                    finally:
                        release_cat(admin, found, 0)
                finally:
                    release(admin, 0)
        finally:
            close(handle)
        return best

    def check(path, look_in_catalogs=True):
        """(dov'e' la firma, chi ha firmato): ("incorporata" o "catalogo", nome), ("", "") se non e' valida."""
        inside = verify(1, FileInfo(ctypes.sizeof(FileInfo), path, None, None))
        if inside == MICROSOFT_ORG:
            return "incorporata", inside
        listed = in_catalogs(path) if catalogs and look_in_catalogs else None
        if listed == MICROSOFT_ORG or (inside is None and listed is not None):
            return "catalogo", listed
        return ("incorporata", inside) if inside is not None else ("", "")

    return check


def firma(path, catalogs=True):
    """(dov'e' la firma, chi ha firmato) secondo Windows, ("", "") se il file non ha una firma valida."""
    global _trust
    with _trust_lock:
        if _trust is None:
            _trust = _windows_trust()
    return _trust(str(path), catalogs)


def worth_checking(path):
    """Solo programmi e librerie: li' una firma e' probabile e il controllo conviene."""
    try:
        if not 0 < os.path.getsize(path) <= SIGN_MAX:
            return False
        if os.path.splitext(str(path))[1].lower() in SIGNABLE:
            return True
        if not (is_protected(path) or installed_software(path)):
            return False
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"
    except OSError:
        return False


class Firme:
    """Controllo veloce delle firme: si usa solo dopo una prova riuscita su questo computer."""
    def __init__(self):
        self.state = None  # None = non ancora provato
        self.lock = threading.Lock()

    def ready(self):
        with self.lock:
            if self.state is None:
                self.state = self.test()
            return self.state

    def test(self):
        if os.name != "nt":
            return False
        try:
            r = subprocess.run(helper_command("--prova-firme"), capture_output=True, text=True, errors="replace",
                               timeout=120, creationflags=NO_WINDOW)
        except Exception as e:
            debug(f"controllo veloce delle firme: non provato ({e!r})")
            return False
        debug("controllo veloce delle firme: " + (f"attivo {r.stdout.strip()}" if r.returncode == 0 else
                                                  f"non disponibile (codice {r.returncode}) {r.stderr[-300:]}"))
        return r.returncode == 0

    def status(self, path):
        """Come signer(), ma veloce: "microsoft", "altro", oppure "" (nessuna firma valida o non controllata)."""
        try:
            if not (worth_checking(path) and self.ready()):
                return ""
            # i cataloghi di Windows valgono per i file di sistema e dei programmi: altrove non li cerco
            where, name = firma(path, is_protected(path) or installed_software(path))
            return ("microsoft" if name == MICROSOFT_ORG else "altro") if where else ""
        except Exception as e:
            debug(f"firma non controllata {path}: {e!r}")
            return ""


# ----------------------------------------------------------------- secondo motore (regole di riconoscimento)
# Riconosce le famiglie di virus da come sono costruiti, quindi anche varianti che gli elenchi non hanno.
# Gira in processi a parte: non rallenta la finestra e, se si bloccasse, non porta giu' il programma.
SECOND_SOURCE = "Secondo motore"
RULES_URL = ("https://github.com/YARAHQ/yara-forge/releases/latest/download/"
             "yara-forge-rules-extended.zip")
RULES_FILE = APP_DIR / "regole2.dat"  # gia' compilate e compresse: cosi' nessun antivirus le scambia per un virus
RULES_EXT = (EXEC_EXT - {".jar", ".apk"}) | {".sys", ".ocx", ".cpl", ".psm1", ".vbe", ".jse", ".wsf", ".doc", ".xls",
                                            ".ppt", ".rtf", ".pdf"}
RULES_MAX = 32 * 1024 * 1024
# dati e testi: non li apre nemmeno per guardarne l'intestazione
DATA_EXT = SKIP_EXT | {".txt", ".json", ".xml", ".html", ".htm", ".css", ".csv", ".ini", ".yml", ".yaml", ".toml",
                       ".map", ".py", ".h", ".c", ".cpp", ".cs", ".java", ".ts", ".svg", ".po", ".mo", ".lang",
                       ".properties", ".manifest", ".xsd", ".sql", ".srt", ".vtt", ".docx", ".xlsx", ".pptx",
                       ".zip", ".7z", ".rar", ".gz"}
RULE_SOURCES = ("ARKBIRD_SOLG", "ARTIFACTDROP", "AVASTTI", "BINARYALERT", "BLACKBERRY", "CADOSECURITY", "CAPE",
                "CHECK_POINT", "CLUSTER25", "COD3NYM", "CRAIU", "DEADBITS", "DELIVRTO", "DITEKSHEN", "DR4K0NIA",
                "DRAGON_THREAT_LABS", "ELASTIC", "ELCEEF", "EMBEERESEARCH", "ESET", "FIREEYE", "GCTI", "HARFANGLAB",
                "JPCERTCC", "LOLDRIVERS", "MALPEDIA", "MCAFEE", "MICROSOFT", "NCSC", "R3C0NST", "REVERSINGLABS",
                "RUSSIANPANDA", "SBOUSSEADEN", "SECUINFRA", "SEKOIA", "SENTINELONE", "SIGNATURE_BASE", "SYNACKTIV",
                "TELEKOM_SECURITY", "TRELLIX_ARC", "VOLEXITY", "WITHSECURELABS")


RULES_STAMP = RULES_FILE.with_suffix(".versione")  # con quale versione del motore sono state preparate


def rules_engine_version():
    try:
        return importlib.metadata.version("yara-x")
    except Exception:
        return ""


def rules_current():
    """Regole presenti e preparate dalla versione installata del motore (altre non si caricherebbero)."""
    try:
        return RULES_FILE.exists() and RULES_STAMP.read_text(encoding="utf-8") == rules_engine_version()
    except OSError:
        return False


def rule_label(name):
    """Nome della regola senza il gruppo che l'ha scritta: nel programma non compaiono nomi di fornitori."""
    for source in RULE_SOURCES:
        if name.startswith(source + "_"):
            name = name[len(source) + 1:]
            break
    return re.sub(r"^INDICATOR_|_Auto$", "", name) or "minaccia"


class SecondEngine:
    """Processi che tengono caricate le regole e controllano un file alla volta."""
    def __init__(self):
        self.size = 2 if total_ram_gb() >= 8 else 1
        self.lock = threading.Lock()
        self.free = queue.Queue()
        self.procs = set()
        self.failures = 0
        self.stops = 0  # quante volte e' stato fermato: chi aspettava il suo turno rinuncia
        self._installed = None

    def installed(self):
        if self._installed is None:
            self._installed = importlib.util.find_spec("yara_x") is not None
        return self._installed

    def available(self):
        return self.failures < 3 and self.installed() and rules_current()

    def applies(self, path, size):
        """Programmi, script e documenti: le cose che possono contenere codice."""
        if not 0 < size <= RULES_MAX:
            return False
        ext = os.path.splitext(path)[1].lower()
        if ext in RULES_EXT:
            return True
        if ext in DATA_EXT:
            return False
        try:
            with open(path, "rb") as f:
                head = f.read(8)
        except OSError:
            return False
        return head[:2] == b"MZ" or head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

    def command(self):
        return helper_command("--motore2", str(RULES_FILE))

    def give_up(self):
        RULES_STAMP.unlink(missing_ok=True)  # le regole potrebbero essere rovinate: al prossimo giro le rifaccio

    def _start(self):
        proc = subprocess.Popen(self.command(), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                creationflags=NO_WINDOW | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))
        lower_priority(proc)
        if self._answer(proc, 120).strip() != b"pronto":
            Engine.end_process(proc)
            raise RuntimeError("il motore non si avvia")
        return proc

    @staticmethod
    def _answer(proc, seconds):
        timer = threading.Timer(seconds, proc.kill)  # se non risponde lo chiudo: la lettura torna vuota
        timer.daemon = True
        timer.start()
        try:
            return proc.stdout.readline()
        finally:
            timer.cancel()

    def _take(self):
        stops = self.stops
        while True:
            if stops != self.stops:
                raise RuntimeError("secondo motore fermato")
            try:
                return self.free.get_nowait()
            except queue.Empty:
                pass
            with self.lock:
                slot = object() if len(self.procs) < self.size and stops == self.stops else None
                if slot:
                    self.procs.add(slot)  # posto prenotato mentre il processo si avvia
            if slot:
                try:
                    proc = self._start()
                except Exception:
                    with self.lock:
                        self.procs.discard(slot)
                        self.failures += 1
                        too_many = self.failures >= 3
                    if too_many:
                        self.give_up()
                    raise
                with self.lock:
                    self.failures = 0
                    if slot not in self.procs:  # fermato nel frattempo
                        Engine.end_process(proc)
                        raise RuntimeError("secondo motore fermato")
                    self.procs.discard(slot)
                    self.procs.add(proc)
                return proc
            try:
                return self.free.get(timeout=1)
            except queue.Empty:
                continue

    def scan(self, path):
        """Nomi delle regole che riconoscono il file (lista vuota = pulito). Errore se non riesce."""
        return [rule_label(n) for n in self.ask(path)["r"]]

    def ask(self, path):
        """Manda un percorso a uno dei processi e ne ritorna la risposta."""
        proc = self._take()
        try:
            proc.stdin.write(json.dumps(str(path)).encode("ascii") + b"\n")
            proc.stdin.flush()
            line = self._answer(proc, 90)
            if not line:
                raise RuntimeError("il secondo motore non risponde")
            out = json.loads(line)
        except BaseException:
            with self.lock:
                self.procs.discard(proc)
            Engine.end_process(proc)
            raise
        with self.lock:
            if proc in self.procs:
                self.free.put(proc)
        if "e" in out:
            raise RuntimeError(out["e"])
        return out

    def stop(self):
        with self.lock:
            self.stops += 1
            procs, self.procs = self.procs, set()
            self.free = queue.Queue()
        for p in procs:
            if isinstance(p, subprocess.Popen):
                Engine.end_process(p)


# ----------------------------------------------------------------- terzo motore (intelligenza artificiale)
# Riconosce programmi mai visti da "come sono fatti": 2568 misure (intestazioni, sezioni, funzioni usate, testi,
# entropia) date in pasto a 500 alberi di decisione, addestrati su milioni di file. Non e' una certezza: quello
# che trova viene solo segnalato, mai spostato da solo.
# Le misure sono quelle di EMBER2024 ("thrember", licenza Apache 2.0: vedi LICENZE.txt), riscritte per usare
# solo numpy e pefile. Il modello e' quello pubblicato dallo stesso progetto: si scarica una volta sola e deve
# avere esattamente l'impronta prevista.
# Licenza: http://www.apache.org/licenses/LICENSE-2.0
AI_SOURCE = "Terzo motore"
AI_URL = "https://huggingface.co/joyce8/EMBER2024-benchmark-models/resolve/main/EMBER2024_PE.model"
AI_SHA256 = "4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99"  # modello provato
AI_SOGLIA = 0.99  # sopra: solo segnalato. Sui 479 programmi sani provati col modello vero nessuno ci arriva
AI_FILE = APP_DIR / "modello3.txt"
AI_MAX = 24 * 1024 * 1024
AI_PACKAGES = ("numpy", "pefile", "signify==0.7.1")  # le versioni dopo la 0.7 leggono le firme in altro modo
# signify 0.7.1 si scarica come sorgente (e' solo Python): i compilati si pretendono per gli altri due
AI_BINARY = "--only-binary=numpy,pefile"
AI_PROGRAMS = {".exe", ".scr", ".com", ".pif", ".cpl"}
AI_LIBRARIES = {".dll", ".sys", ".ocx", ".pyd", ".drv", ".ax", ".efi"}  # solo se appena arrivate

# avvisi che il lettore dei programmi puo' dare: anche questi sono misure (l'ordine conta)
AI_WARNINGS = """AddressOfEntryPoint lies outside the sections' boundaries...
Bad RVA in relocation data...
Byte 0x...
Corrupt header...
Damaged Import Table information...
Don't know how to parse LOAD_CONFIG information for non-PE32...
Error, too many imported symbols...
Error parsing a resource directory data entry...
Error parsing export directory at RVA...
Error parsing resource of type RT_STRING at...
Error parsing StringFileInfo/VarFileInfo struct...
Error parsing the Delay import directory...
Error parsing the Delay import directory at RVA...
Error parsing the import directory at RVA...
Error parsing the import directory. Invalid Import data at RVA...
Error parsing the import table. Entries go beyond bounds...
Error parsing the import table. AddressOfData overlaps with THUNK_DATA for THUNK at RVA...
Error parsing the import table. Invalid data at RVA...
Error parsing the resources directory. Excessively nested table depth...
Error parsing the resources directory. The directory contains...
Error parsing the resources directory. The file contains at least...
Error parsing the resources directory. Entry...
Error parsing the resources directory, attempting to read entry name. Entry names overlap...
Error parsing the resources directory, attempting to read entry name. Can't read unicode string at offset...
Error parsing the version information, attempting to read OffsetToData with RVA...
Error parsing the version information, attempting to read VS_VERSION_INFO string...
Error parsing the version information, attempting to read VarFileInfo Var string...
Error parsing the version information, attempting to read StringFileInfo string...
Error parsing the version information, attempting to read StringTable string...
Error parsing the version information, attempting to read StringTable Key string...
Error parsing the version information, to read StringTable Value string...
Excessive number of imports...
Export directory contains more than 10 repeated entries...
Failed parsing FunctionEntry of UNWIND_INFO at...
Failed rendering pascal string, attempting to read from RVA 0x...
Failed rendering unicode string, attempting to read from RVA 0x...
Failed to process directory...
FunctionEntry of UNWIND_INFO at...
If SectionAlignment...
If FileAlignment > 0x200 it should be a power of 2. Value...
Imported symbols contain entries typical of packed executables...
Invalid bdd dynamic relocation...
Invalid bdd info...
Invalid debug information...
Invalid function override header...
Invalid function override info...
Invalid IMAGE_DYNAMIC_RELOCATION_TABLE information...
Invalid LOAD_CONFIG information...
Invalid relocation information. Can't read...
Invalid relocation information. SizeOfBlock too large...
Invalid relocation information. VirtualAddress outside...
Invalid resources directory. Can't read...
Invalid resources directory. Can't parse directory data at RVA...
Invalid TLS information. Can't read...
Invalid type 0x...
Invalid VS_VERSION_INFO block...
No parsing available for IMAGE_DYNAMIC_RELOCATION_TABLE...
Overlapping offsets in relocation data...
Possibly corrupt file. AddressOfEntryPoint lies outside the file...
Relocating image but PE does not have (or pefile cannot parse) a DIRECTORY_ENTRY_BASERELOC...
Resource size...
Rich Header is malformed...
Rich Header is not in Microsoft format, possibly malformed...
RVA AddressOfFunctions in the export directory points to an invalid...
RVA AddressOfNames in the export directory points to an invalid...
RVA of IMAGE_BOUND_IMPORT_DESCRIPTOR points...
SizeOfHeaders is smaller than AddressOfEntryPoint...
Suspicious flags set for section...
Suspicious NumberOfRvaAndSizes in the Optional Header...
Suspicious value found parsing section...
The Bound Imports directory exists but can't be parsed...
Too many warnings parsing section. Aborting...
Too many errors parsing the Delay import directory...
Too many errors parsing the import directory...
Too many sections...
Unknown UNWIND_CODE at...
Unsupported version of UNWIND_INFO...
...Contents are null-bytes.
...No data in the file (is this corkami's virtsectblXP?).
...PointerToRawData points beyond the end of the file.
...PointerToRawData should normally be a multiple of FileAlignment, this might imply the file is trying to confuse tools which parse this incorrectly.
...SizeOfRawData is larger than file.
...VirtualSize is extremely large > 256MiB
...VirtualAddress is beyond 0x10000000
...symbol entries. Assuming corrupt.
...ordinal entries. Assuming corrupt.
...Assuming corrupt.""".split("\n")


def murmur3(data):
    """MurmurHash3 a 32 bit con segno: serve a mettere nomi qualsiasi in un numero fisso di caselle."""
    h, whole = 0, len(data) & ~3

    def scramble(k):
        k = (k * 0xcc9e2d51) & 0xffffffff
        k = ((k << 15) | (k >> 17)) & 0xffffffff
        return (k * 0x1b873593) & 0xffffffff
    for i in range(0, whole, 4):
        h ^= scramble(int.from_bytes(data[i:i + 4], "little"))
        h = ((h << 13) | (h >> 19)) & 0xffffffff
        h = (h * 5 + 0xe6546b64) & 0xffffffff
    if len(data) > whole:
        h ^= scramble(int.from_bytes(data[whole:], "little"))
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85ebca6b) & 0xffffffff
    h ^= h >> 13
    h = (h * 0xc2b2ae35) & 0xffffffff
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def hashed(np, pairs, size, signed=True):
    """Coppie (nome, valore) sommate in `size` caselle, come fa l'addestramento del modello."""
    out = np.zeros(size)
    for name, value in pairs:
        if value == 0:
            continue
        h = murmur3(name.encode("utf-8", errors="replace"))
        index = (2147483647 - (size - 1)) % size if h == -2147483648 else abs(h) % size
        out[index] += -value if signed and h < 0 else value
    return out


def ai_entropy(np, data):
    """Quanto e' "a caso" un blocco di byte (0 = tutto uguale, 8 = del tutto casuale)."""
    if not data:
        return 0.0
    entropy, total = 0, len(data)
    for count in np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).tolist():
        if count:
            p = float(count) / total
            entropy -= p * math.log(p, 2)
    return entropy


def ai_strings(np, data):
    """Misure sui testi leggibili dentro il file: quanti, come sono, e quanti contengono parole indicative."""
    found = re.findall(b"[\x20-\x7f]{5,}", data)
    if found:
        average = sum(len(s) for s in found) / len(found)
        counts = np.bincount(np.frombuffer(b"".join(found), dtype=np.uint8) - 32, minlength=96)
        total = counts.sum()
        p = counts.astype(np.float32) / total
        used = np.where(counts)[0]
        entropy = np.sum(-p[used] * np.log2(p[used]))
    else:
        average, counts, entropy, total = 0, np.zeros((96,), dtype=np.float32), 0, 0
    text = b"\n".join(found).decode("latin-1")
    low = text.lower()  # per i testi senza distinzione tra maiuscole e minuscole

    def containing(source, needle):
        """Quanti testi contengono la parola o lo schema (ognuno conta una volta sola)."""
        seen, pos = 0, 0
        while True:
            if isinstance(needle, str):
                pos = source.find(needle, pos)
                if pos < 0:
                    return seen
                end = source.find("\n", pos)
            else:
                match = needle.search(source, pos)
                if not match:
                    return seen
                end = source.find("\n", match.end())
            seen += 1
            if end < 0:
                return seen
            pos = end + 1

    ipv4 = r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
    mac = r"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b"
    words = {name: (text, name) for name in (
        "/dev/", "/proc/", "/bin/", "/usr/", "/tmp/", "/URI", "/FlateDecode", "/EmbeddedFile", "Invoke-Expression",
        "Invoke-Command", "Start-process", "crypt")}
    words.update({name: (low, name.lower()) for name in (
        "html", "javascript", "<script", "powershell", "http://", "https://", "useragent", "cookie", "internet",
        "download", "connect", "base64", "encode", "decode", "cache", "certificate", "clipboard", "command",
        "create", "debug", "delete", "desktop", "directory", "disk", "environment", "enum", "exit", "file",
        "hostname", "install", "hidden", "keyboard", "memory", "module", "mutex", "password", "privilege",
        "process", "remote", "resource", "security", "service", "shell", "snapshot", "system", "thread", "token",
        "wallet", "window")})
    words.update({
        "dos_msg": (text, "!This program "), "get": (low, "get /"), "post": (low, "post /"), "http": (low, "http/"),
        "ftp": (low, "ftp:"), "useragent": (low, "user-agent"), "onlick": (low, "onclick"),
        ".click(": (low, re.compile(".click")), "file_path": (text, re.compile(r"\bC:/")),
        "registry_key": (text, re.compile(r"\b(?:KHEY_|KHLM|HKCU)")),
        "url": (text, re.compile(r"\b(?:http|https|ftp):\/\/[a-zA-Z0-9\-._~:?#\[\]@!$&'()*+,;=]+")),
        "ipv4_addr": (text, re.compile(ipv4)),
        "ipv6_addr": (text, re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b"
                                       r"|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b")),
        "mac_addr": (text, re.compile(mac)), "email_addr": (text, re.compile(mac)),
        "btc_wallet": (text, re.compile("[13][a-km-zA-HJ-NP-Z1-9]{25,34}")),
        "base64string": (text, re.compile("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"))})
    hits = np.array([containing(*words[name]) for name in sorted(words)], dtype=np.float32)
    share = np.asarray(counts.tolist()) / (float(total) if total > 0 else 1.0)
    return np.hstack([len(found), average, int(total), share, float(entropy), hits]).astype(np.float32)


def ai_header(np, pefile, pe):
    machines = ("UNKNOWN I386 R3000 R4000 R10000 WCEMIPSV2 ALPHA SH3 SH3DSP SH3E SH4 SH5 ARM THUMB ARMNT AM33 "
                "POWERPC POWERPCFP IA64 MIPS16 ALPHA64 AXP64 MIPSFPU MIPSFPU16 TRICORE CEF EBC RISCV32 RISCV64 "
                "RISCV128 LOONGARCH32 LOONGARCH64 AMD64 M32R ARM64 CEE").split()
    subsystems = ("UNKNOWN NATIVE WINDOWS_GUI WINDOWS_CUI OS2_CUI POSIX_CUI NATIVE_WINDOWS WINDOWS_CE_GUI "
                  "EFI_APPLICATION EFI_BOOT_SERVICE_DRIVER EFI_RUNTIME_DRIVER EFI_ROM XBOX "
                  "WINDOWS_BOOT_APPLICATION").split()
    image_flags = ("RELOCS_STRIPPED EXECUTABLE_IMAGE LINE_NUMS_STRIPPED LOCAL_SYMS_STRIPPED AGGRESIVE_WS_TRIM "
                   "LARGE_ADDRESS_AWARE 16BIT_MACHINE BYTES_REVERSED_LO 32BIT_MACHINE DEBUG_STRIPPED "
                   "REMOVABLE_RUN_FROM_SWAP NET_RUN_FROM_SWAP SYSTEM DLL UP_SYSTEM_ONLY BYTES_REVERSED_HI").split()
    dll_flags = ("HIGH_ENTROPY_VA DYNAMIC_BASE FORCE_INTEGRITY NX_COMPAT NO_ISOLATION NO_SEH NO_BIND APPCONTAINER "
                 "WDM_DRIVER GUARD_CF TERMINAL_SERVER_AWARE").split()
    coff, opt = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    machine = pefile.MACHINE_TYPE.get(coff.Machine, "IMAGE_FILE_MACHINE_UNKNOWN")[len("IMAGE_FILE_MACHINE_"):]
    subsystem = pefile.SUBSYSTEM_TYPE.get(opt.Subsystem, "IMAGE_SUBSYSTEM_UNKNOWN")[len("IMAGE_SUBSYSTEM_"):]
    values = [coff.TimeDateStamp, coff.NumberOfSections, coff.NumberOfSymbols, coff.SizeOfOptionalHeader,
              coff.PointerToSymbolTable, machines.index(machine) if machine in machines else 0,
              subsystems.index(subsystem) if subsystem in subsystems else 0]
    values += [getattr(opt, name, 0) for name in (
        "MajorImageVersion", "MinorImageVersion", "MajorLinkerVersion", "MinorLinkerVersion",
        "MajorOperatingSystemVersion", "MinorOperatingSystemVersion", "MajorSubsystemVersion",
        "MinorSubsystemVersion", "SizeOfCode", "SizeOfHeaders", "SizeOfImage", "SizeOfInitializedData",
        "SizeOfUninitializedData", "SizeOfStackReserve", "SizeOfStackCommit", "SizeOfHeapReserve",
        "SizeOfHeapCommit", "AddressOfEntryPoint", "BaseOfCode", "ImageBase", "SectionAlignment", "CheckSum",
        "NumberOfRvaAndSizes")]
    values += [bool(getattr(coff, "IMAGE_FILE_" + flag, False)) for flag in image_flags]
    values += [bool(getattr(opt, "IMAGE_DLLCHARACTERISTICS_" + flag, False)) for flag in dll_flags]
    values += [getattr(pe.DOS_HEADER, name, 0) for name in (
        "e_magic e_cblp e_cp e_crlc e_cparhdr e_minalloc e_maxalloc e_ss e_sp e_csum e_ip e_cs e_lfarlc e_ovno "
        "e_oemid e_oeminfo e_lfanew").split()]
    return np.array(values, dtype=np.float64).astype(np.float32)


def ai_sections(np, pefile, pe, data):
    def name_of(section):
        return section.Name.strip(b"\x00").decode(errors="ignore").lower()
    entry, start = "", pe.OPTIONAL_HEADER.AddressOfEntryPoint
    for section in pe.sections:
        if section.contains_rva(start):
            entry = name_of(section)
    i = 0
    while entry == "" and i < len(pe.sections):
        if pe.sections[i].Characteristics & 0x20000000:
            entry = name_of(pe.sections[i])
        i += 1
    sections = [dict(name=name_of(s), size=s.SizeOfRawData, entropy=ai_entropy(np, s.get_data()),
                     vsize=s.Misc_VirtualSize, ratio=s.SizeOfRawData / len(data),
                     vratio=s.SizeOfRawData / max(s.Misc_VirtualSize, 1),
                     props=[flag[10:] for flag, _ in pefile.section_characteristics if s.__dict__[flag]])
                for s in pe.sections]
    extra = pe.get_overlay()  # dati aggiunti dopo la fine del programma
    extra = (len(extra), len(extra) / len(data), ai_entropy(np, extra)) if extra is not None else (0, 0, 0)
    entropies = [s["entropy"] for s in sections] + [extra[2], 0]
    ratios = [s["ratio"] for s in sections] + [extra[1], 0]
    vratios = [s["vratio"] for s in sections] + [0]
    general = [len(sections), sum(1 for s in sections if s["size"] == 0), sum(1 for s in sections if s["name"] == ""),
               sum(1 for s in sections if "MEM_READ" in s["props"] and "MEM_EXECUTE" in s["props"]),
               sum(1 for s in sections if "MEM_WRITE" in s["props"]), max(entropies), min(entropies), max(ratios),
               min(ratios), max(vratios), min(vratios)]
    return np.hstack([general,
                      hashed(np, [(s["name"], s["size"]) for s in sections], 50),
                      hashed(np, [(s["name"], s["vsize"]) for s in sections], 50),
                      hashed(np, [(s["name"], s["entropy"]) for s in sections], 50),
                      hashed(np, [(f"{s['name']}:{p}", 1) for s in sections for p in s["props"]], 50),
                      hashed(np, [(entry, 1)], 10), extra]).astype(np.float32)


def ai_tables(np, pe):
    """Funzioni usate, funzioni offerte e posizione delle tabelle del programma."""
    imports = {}
    for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = library.dll.decode(errors="replace")
        imports[dll] = []
        for item in library.imports:
            if item.name is not None and len(item.name):
                imports[dll].append(item.name.decode(errors="replace")[:10000])
            elif item.ordinal is not None:
                imports[dll].append(f"{dll}:ordinal{item.ordinal}")
    if imports:
        libraries = list(set(name.lower() for name in imports))
        functions = [name.lower() + ":" + f for name, used in imports.items() for f in used]
        imported = np.hstack([[len(functions), len(libraries)], hashed(np, [(n, 1) for n in libraries], 256, False),
                              hashed(np, [(n, 1) for n in functions], 1024, False)]).astype(np.float32)
    else:
        imported = np.zeros(2 + 256 + 1024, dtype=np.float32)
    exports = []
    for item in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []):
        if item.name is not None and len(item.name):
            exports.append(item.name.decode(errors="replace")[:10000])
        elif item.ordinal is not None:
            exports.append(f"ordinal{item.ordinal}")
    # il primo numero e' sempre 128 quando ci sono funzioni offerte: cosi' il modello le ha imparate
    exported = (np.hstack([[128], hashed(np, [(n, 1) for n in exports], 128)]).astype(np.float32) if exports
                else np.zeros(1 + 128, dtype=np.float32))
    order = ("EXPORT IMPORT RESOURCE EXCEPTION SECURITY BASERELOC DEBUG COPYRIGHT GLOBALPTR TLS LOAD_CONFIG "
             "BOUND_IMPORT IAT DELAY_IMPORT COM_DESCRIPTOR RESERVED").split()
    folders = np.zeros(2 * len(order) + 2, dtype=np.float32)
    relocs, dynamic = int(pe.has_relocs()), int(pe.has_dynamic_relocs())
    for folder in list(pe.OPTIONAL_HEADER.DATA_DIRECTORY)[:-1]:  # l'ultima non conta
        i = order.index(str(folder.name).replace("IMAGE_DIRECTORY_ENTRY_", ""))
        folders[2 * i], folders[2 * i + 1] = folder.Size, folder.VirtualAddress
    folders[-2], folders[-1] = relocs, dynamic
    return imported, exported, folders


def ai_signature(np, pe, data):
    """Misure sulla firma digitale. Senza firma sono tutte a zero."""
    keys = ("num_certs self_signed empty_program_name no_countersigner parse_error chain_max_depth "
            "latest_signing_time signing_time_diff").split()
    out = dict.fromkeys(keys, 0)
    table = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(table) > 4 and table[4].Size:
        try:
            from signify.authenticode import SignedPEFile
        except Exception:
            SignedPEFile = None
        if SignedPEFile:
            try:
                for signed in SignedPEFile(io.BytesIO(data)).iter_signed_datas():
                    out["num_certs"] += 1
                    info = signed.signer_info
                    if info.program_name is None:
                        out["empty_program_name"] = 1
                    if info.countersigner is not None:
                        when = info.countersigner.signing_time.timestamp()
                        if when >= out["latest_signing_time"]:
                            out["latest_signing_time"] = when
                        out["signing_time_diff"] = when - pe.FILE_HEADER.TimeDateStamp
                    else:
                        out["no_countersigner"] = 1
                    certs = signed.certificates
                    out["chain_max_depth"] = max(out["chain_max_depth"], len(certs))
                    if any(c.issuer == c.subject for c in certs[:-1]):
                        out["self_signed"] = 1
            except Exception:
                out["parse_error"] = 1
    return np.array([out[k] for k in keys], dtype=np.float64).astype(np.float32)


def ai_warnings(np, pe, frequent=()):
    seen = set()
    for warning in set(pe.get_warnings()) | set(frequent):
        match = next((w for w in AI_WARNINGS if w.startswith("...") and warning.endswith(w[3:])), None)
        if match is None:  # tra gli inizi uguali vale il piu' preciso
            starts = [w for w in AI_WARNINGS if not w.startswith("...") and warning.startswith(w[:-3])]
            match = max(starts, key=len, default=None)
        if match is not None:
            seen.add(match)
    out = np.zeros(len(AI_WARNINGS) + 1, dtype=np.float32)
    for match in seen:
        out[AI_WARNINGS.index(match)] = 1.0
    out[-1] = len(seen)
    return out


def ai_features(data):
    """Le 2568 misure di un programma di Windows; None se non e' un programma che si riesce a leggere."""
    import numpy as np
    import pefile
    if data[:2] != b"MZ":
        return None
    try:
        # lettura completa in due tempi: cosi' si salta un conteggio dei byte che pefile fa byte per byte
        # (lo stesso avviso lo ricavo dopo dal conteggio di numpy)
        pe = pefile.PE(data=data, fast_load=True)
        pe.full_load()
    except (pefile.PEFormatError, AttributeError):
        return None
    size = len(data)
    raw = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(raw, minlength=256).astype(np.float32)
    general = np.array([size, ai_entropy(np, data), 1, *(data[i] if size > i else 0 for i in range(4))],
                       dtype=np.float64).astype(np.float32)
    histogram = counts / counts.sum()
    window, step = 2048, 1024  # byte e "disordine" insieme, a finestre
    table = np.zeros((16, 16), dtype=np.int32)
    for start in range(0, max(size - window, 0) + 1, step):
        block = np.bincount(raw[start:start + window] >> 4, minlength=16)
        p = block.astype(np.float32) / window
        used = np.where(block)[0]
        level = min(int(np.sum(-p[used] * np.log2(p[used])) * 2 * 2), 15)
        table[level, :] += block
    byteentropy = table.flatten().astype(np.float32)
    byteentropy = byteentropy / byteentropy.sum()
    text = ai_strings(np, data)
    header = ai_header(np, pefile, pe)
    sections = ai_sections(np, pefile, pe, data)
    imported, exported, folders = ai_tables(np, pe)
    rich = pe.RICH_HEADER.values if pe.RICH_HEADER is not None else []
    if rich:
        pairs = [(str(rich[i]), rich[i + 1]) for i in range(0, len(rich) - 1, 2)]
        rich = np.hstack([len(rich) // 2, hashed(np, pairs, 32)]).astype(np.float32)
    else:
        rich = np.zeros(1 + 32, dtype=np.float32)
    signature = ai_signature(np, pe, data)
    frequent = [f"Byte 0x{byte:02x} makes up {100.0 * count / size:.4f}% of the file's contents. "
                "This may indicate truncation / malformation."
                for byte, count in enumerate(np.bincount(raw, minlength=256).tolist())
                if count / size > (0.5 if byte == 0 else 0.15)]
    return np.hstack([general, histogram, byteentropy, text, header, sections, imported, exported, folders, rich,
                      signature, ai_warnings(np, pe, frequent)]).astype(np.float32)


class Forest:
    """Gli alberi di decisione del modello (formato testo di LightGBM): per usarli non serve altro."""

    def __init__(self, text):
        head, trees, block = {}, [], None
        for line in text.split("\n"):
            key, sep, value = line.strip().partition("=")
            if key == "Tree":
                block = {}
                trees.append(block)
            elif key == "end of trees":
                break
            elif sep:
                (head if block is None else block)[key] = value
        if not trees or not head.get("objective", "").startswith("binary"):
            raise ValueError("modello non riconosciuto")
        self.features = int(head["max_feature_idx"]) + 1
        found = re.search(r"sigmoid:([0-9.eE+-]+)", head["objective"])
        self.sigmoid = float(found.group(1)) if found else 1.0

        def numbers(block, key, kind):
            return [kind(v) for v in block.get(key, "").split()]
        self.trees = [(numbers(t, "split_feature", int), numbers(t, "threshold", float),
                       numbers(t, "decision_type", int), numbers(t, "left_child", int),
                       numbers(t, "right_child", int), numbers(t, "leaf_value", float),
                       numbers(t, "cat_boundaries", int), numbers(t, "cat_threshold", int)) for t in trees]

    def score(self, x):
        """Probabilita' (da 0 a 1) che il file descritto dalle misure x sia dannoso."""
        total = 0.0
        for feature, threshold, kind, left, right, leaf, bounds, bits in self.trees:
            node = 0 if feature else -1
            while node >= 0:
                value, how = x[feature[node]], kind[node]
                if how & 1:  # misura a categorie: si guarda se il valore e' nell'insieme
                    go = False
                    number = int(value) if value == value else -1
                    if number >= 0:
                        group = int(threshold[node])
                        first, last = bounds[group], bounds[group + 1]
                        if number // 32 < last - first:
                            go = bits[first + number // 32] >> (number % 32) & 1
                else:
                    missing = how >> 2 & 3
                    if value != value and missing != 2:
                        value = 0.0
                    if (missing == 1 and -1e-35 <= value <= 1e-35) or (missing == 2 and value != value):
                        go = how & 2
                    else:
                        go = value <= threshold[node]
                node = left[node] if go else right[node]
            total += leaf[~node]
        return 1.0 / (1.0 + math.exp(-self.sigmoid * total))


_ai_checked = {}  # l'impronta del modello si ricalcola solo se il file cambia


def ai_model_ready():
    try:
        info = AI_FILE.stat()
        key = (str(AI_FILE), info.st_size, info.st_mtime_ns, AI_SHA256)
        if key not in _ai_checked:
            _ai_checked.clear()
            _ai_checked[key] = hashlib.sha256(AI_FILE.read_bytes()).hexdigest() == AI_SHA256
        return bool(AI_SHA256) and _ai_checked[key]
    except OSError:
        return False


def ai_wants(path, arrival=False):
    """Quali file guarda il terzo motore: programmi che non fanno parte di Windows o dei programmi installati;
    le librerie solo dove arrivano le cose nuove."""
    if is_protected(path) or installed_software(path):
        return False
    ext = os.path.splitext(path)[1].lower()
    if ext in AI_LIBRARIES:
        return arrival or from_outside(path)
    if ext in AI_PROGRAMS:
        return True
    if ext in DATA_EXT:
        return False
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"  # un programma con un altro nome
    except OSError:
        return False


def ai_detail(probability):
    percent = f"{min(probability, 0.999) * 100:.1f}".replace(".", ",")
    return f"Sembra dannoso (IA: {percent}%)"


def install_components():
    """Scarica i componenti del terzo motore per chi si e' aggiornato senza rilanciare l'installazione."""
    if os.name != "nt":
        return False
    safe = ["-P"] if sys.version_info >= (3, 11) else []
    try:
        r = subprocess.run([python_exe(), *safe, "-m", "pip", "install", "--disable-pip-version-check",
                            "--no-input", "--progress-bar", "off", AI_BINARY, *AI_PACKAGES],
                           capture_output=True, text=True, errors="replace", timeout=900, creationflags=NO_WINDOW)
    except Exception as e:
        debug(f"componenti del terzo motore: {e!r}")
        return False
    debug(f"componenti del terzo motore: codice {r.returncode} {(r.stdout + r.stderr)[-600:]}")
    importlib.invalidate_caches()
    user = site.getusersitepackages()  # se e' nata ora, questo processo non la conosce ancora
    if os.path.isdir(user) and user not in sys.path:
        site.addsitedir(user)
    return r.returncode == 0


class ThirdEngine(SecondEngine):
    """Un processo a parte che tiene caricato il modello e misura un file alla volta."""

    def __init__(self):
        super().__init__()
        self.size = 1

    def installed(self):
        if not self._installed:  # puo' comparire mentre il programma e' aperto
            self._installed = all(importlib.util.find_spec(name) for name in ("numpy", "pefile"))
        return self._installed

    def available(self):
        return self.failures < 3 and self.installed() and ai_model_ready()

    def applies(self, path, size, arrival=False):
        return 0 < size <= AI_MAX and ai_wants(path, arrival)

    def command(self):
        return helper_command("--motore3", str(AI_FILE))

    def give_up(self):
        debug("terzo motore: non si avvia, lo lascio spento fino al prossimo avvio")

    def scan(self, path):
        """Probabilita' che sia dannoso, o None se non e' un programma leggibile."""
        return self.ask(path).get("p")


SCAN_LIMIT = 120  # secondi massimi di analisi per un singolo file
PARTIAL = "Heuristics.Limits.Exceeded"  # il motore non e' arrivato in fondo: non e' una minaccia


ARCHIVES_LIGHT = (".zip", ".jar", ".apk")  # si possono aprire e confrontare con gli elenchi senza il motore
ARRIVAL_PARTS = ("\\downloads\\", "\\desktop\\", "\\temp\\")


UNIX_ARRIVAL_PARTS = ("\\tmp\\", "\\scaricati\\", "\\scrivania\\")


def from_outside(path):
    """True se il file sta dove di solito arrivano le cose nuove."""
    p = str(path).lower().replace("/", "\\")  # le finestre di scelta scrivono C:/... invece di C:\...
    if os.name != "nt":
        places = (user_dir("DOWNLOAD", "Downloads"), user_dir("DESKTOP", "Desktop"))
        if any(part in p for part in UNIX_ARRIVAL_PARTS) or any(str(path).startswith(f"{d}/") for d in places):
            return True
    return any(part in p for part in ARRIVAL_PARTS)


def is_heavy(path, size):
    """Archivi (anche piccoli, ma pieni di file) e file grandi: vanno per ultimi e pochi alla volta."""
    ext = os.path.splitext(path)[1].lower()
    return (ext in (".zip", ".jar", ".apk", ".7z", ".rar", ".iso", ".msi", ".cab") and size > 1024 * 1024) \
        or size > 20 * 1024 * 1024


def installed_software(path):
    """True per i file nelle cartelle dei programmi installati."""
    p = os.path.normcase(os.path.abspath(path))
    if os.name != "nt":
        return any(p.startswith(root + "/") for root in SOFTWARE_ROOTS)
    return any(root and p.startswith(os.path.normcase(root) + os.sep)
               for root in (os.environ.get(v) for v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")))


def scan_threads():
    """Meta' dei processori: la scansione va spedita ma il computer resta usabile."""
    return max(2, min(8, (os.cpu_count() or 4) * 2 // 3))


# ----------------------------------------------------------------- motore veloce (resta in memoria)
class Engine:
    """Avvia clamd una volta sola: carica il database e poi analizza piu' file insieme."""
    broken = 0  # avvii falliti di seguito (li contano tutti i motori: basta che uno parta)

    def __init__(self):
        self.proc = None
        self.port = 0
        self.ready = False
        self.stopped = False  # True quando lo chiudiamo noi (Ferma, chiusura)
        self.use_log = True  # se il motore non parte col suo registro, riprovo senza
        self.conf_name = "motore.conf"
        self.lock = threading.Lock()
        self.local = threading.local()  # una connessione fissa per ogni thread di scansione

    def command(self, cmd, timeout=180):
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as s:
            s.sendall(b"z" + cmd + b"\0")
            buf = b""
            while not buf.endswith(b"\0"):
                data = s.recv(4096)
                if not data:
                    break
                buf += data
        return buf.rstrip(b"\0").decode("utf-8", errors="replace")

    def start(self):
        with self.lock:
            if self.ready and self.proc and self.proc.poll() is None:
                return True
            self.ready = False
            self.stopped = False
            exe = find_clam_tool("clamd")
            if not exe:
                return False
            try:
                with socket.socket() as s:
                    s.bind(("127.0.0.1", 0))
                    self.port = s.getsockname()[1]
                APP_DIR.mkdir(parents=True, exist_ok=True)
                lines = [f"TCPSocket {self.port}", "TCPAddr 127.0.0.1", "Foreground yes", f"MaxThreads {scan_threads() + 2}",
                         "MaxFileSize 50M", "MaxScanSize 120M", "MaxRecursion 10", "MaxFiles 5000",
                         "DetectPUA yes",
                         f"MaxScanTime {SCAN_LIMIT * 1000}", "AlertExceedsMax yes",
                         "ReadTimeout 180", "CommandReadTimeout 60",
                         "StreamMaxLength 100M", "IdleTimeout 120"]
                linux = os.name != "nt" and not MAC
                if self.use_log and not linux:  # su Linux il sistema non lo lascia scrivere li': lo raccolgo io
                    lines += [f'LogFile "{APP_DIR / "motore.log"}"', "LogFileMaxSize 1M", "LogTime yes"]
                if linux:
                    link_system_signatures()
                db = Path(exe).parent / "database" if os.name == "nt" else engine_db_dir()
                if db and db.is_dir():
                    lines.append(f'DatabaseDirectory "{db}"')
                if IS_32:
                    lines.append("ConcurrentDatabaseReload no")  # a 32 bit due copie delle firme non ci stanno
                conf = APP_DIR / self.conf_name
                conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
                proc = self.proc = subprocess.Popen(
                    [exe, f"--config-file={conf}"], stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE if linux else subprocess.DEVNULL,
                    creationflags=NO_WINDOW | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))
                lower_priority(proc)
                if linux:
                    threading.Thread(target=keep_engine_log, args=(proc.stderr,), daemon=True).start()
                end = time.time() + 180
                while time.time() < end and proc.poll() is None and not self.stopped:
                    try:
                        if self.command(b"PING", timeout=2) == "PONG" and not self.stopped:
                            self.ready = True
                            Engine.broken = 0
                            return True
                    except OSError:
                        pass
                    time.sleep(1)
                if self.stopped:  # fermato mentre si avviava (Ferma o chiusura): non e' un guasto
                    self.end_process(proc)
                    self.proc = None
                    return False
                debug("motore veloce non avviato" + (" (riprovo senza il suo registro)" if self.use_log else ""))
                self.use_log = False
                Engine.broken += 1
            except Exception as e:
                debug(f"motore veloce: {e!r}")
                Engine.broken += 1
            self.stop()
            return False

    def close_session(self):
        s = getattr(self.local, "sock", None)
        self.local.sock = None
        if s:
            try:
                s.close()
            except OSError:
                pass

    def _session(self):
        s = getattr(self.local, "sock", None)
        if s is None:
            s = socket.create_connection(("127.0.0.1", self.port), timeout=180)
            s.sendall(b"zIDSESSION\0")
            self.local.sock = s
        return s

    def _reply(self, s):
        buf = b""
        while not buf.endswith(b"\0"):
            chunk = s.recv(4096)
            if not chunk:
                raise ConnectionError("connessione chiusa")
            buf += chunk
        return buf.rstrip(b"\0").decode("utf-8", errors="replace")

    def _session_scan(self, data):
        s = self._session()
        s.sendall(b"zSCAN " + data + b"\0")
        return self._reply(s)

    def scan_bytes(self, data):
        """Controlla dati in memoria, senza file: nome della minaccia, o None se il motore non ci trova nulla."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=60) as s:
            s.sendall(b"zINSTREAM\0" + len(data).to_bytes(4, "big") + data + bytes(4))
            r = self._reply(s)
        if r.endswith(" FOUND"):
            return r[:-6].rsplit(": ", 1)[-1]
        if r.endswith(" OK"):
            return None
        raise RuntimeError(r)

    def _stream_scan(self, path):
        """Manda il contenuto al motore: serve per i file che il motore non riesce ad aprire da solo
        (in uso da altri programmi, percorsi particolari)."""
        with open(path, "rb") as f:
            s = self._session()
            s.sendall(b"zINSTREAM\0")
            for chunk in iter(lambda: f.read(256 * 1024), b""):
                s.sendall(len(chunk).to_bytes(4, "big") + chunk)
            s.sendall(b"\0\0\0\0")
            return self._reply(s)

    def scan(self, path):
        """None se pulito, nome della minaccia se trovata. Solleva un errore se non riesce a controllare."""
        data = str(path).encode("utf-8", errors="surrogateescape")
        try:
            r = self._session_scan(data)
        except (ConnectionError, socket.timeout) as e:
            self.close_session()
            if self.stopped or isinstance(e, socket.timeout):
                raise
            if self.proc is None or self.proc.poll() is not None:
                debug("il motore si e' chiuso da solo: lo riavvio")
                if not self.start():
                    raise
            r = self._session_scan(data)  # connessione scaduta: riprovo una volta
        except OSError:
            self.close_session()
            raise
        if r.endswith(" ERROR"):
            try:
                r = self._stream_scan(path)
            except OSError:
                self.close_session()
                raise
        if r.endswith(" FOUND"):
            return r[:-6].rsplit(": ", 1)[-1]
        if r.endswith(" OK"):
            return None
        self.close_session()
        raise RuntimeError(r)

    def reload(self):
        if self.ready:
            try:
                self.command(b"RELOAD", timeout=10)
            except OSError:
                pass

    def stop(self):
        self.stopped = True
        self.ready = False
        proc, self.proc = self.proc, None
        self.end_process(proc)

    @staticmethod
    def end_process(proc):
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


def change_time(path, st):
    """Ora dell'ultima modifica registrata dal file system: cambia anche se un virus falsifica la data."""
    if os.name != "nt":
        return st.st_ctime_ns
    try:
        import ctypes
        from ctypes import wintypes

        class BasicInfo(ctypes.Structure):
            _fields_ = [("created", ctypes.c_longlong), ("accessed", ctypes.c_longlong),
                        ("written", ctypes.c_longlong), ("changed", ctypes.c_longlong),
                        ("attributes", wintypes.DWORD)]
        k32 = ctypes.WinDLL("kernel32")
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = k32.CreateFileW(str(path), 0x80, 7, None, 3, 0x02000000, None)  # solo gli attributi
        if handle in (None, wintypes.HANDLE(-1).value):
            return 0
        info = BasicInfo()
        ok = k32.GetFileInformationByHandleEx(handle, 0, ctypes.byref(info), ctypes.sizeof(info))
        k32.CloseHandle(handle)
        return info.changed if ok else 0
    except Exception:
        return 0


class CleanCache:
    """Ricorda cio' che e' gia' risultato pulito, senza mai escludere nulla dal controllo:
    - un file invariato (dimensione, date) non viene riletto;
    - un contenuto identico a uno gia' analizzato (stessa impronta) non ripassa dal motore.
    Gli elenchi di minacce vengono riconfrontati ogni volta, e dopo MAX_DAYS il motore rianalizza tutto."""
    MAX_DAYS = 30

    def __init__(self, stamp):
        APP_DIR.mkdir(parents=True, exist_ok=True)
        self.limit = time.time() - self.MAX_DAYS * 86400
        self.lock = threading.Lock()
        self.pending = 0
        self.db = sqlite3.connect(str(APP_DIR / "puliti2.db"), check_same_thread=False)
        try:
            self.prepare(stamp)
        except sqlite3.Error:
            self.db.close()
            raise

    @classmethod
    def open(cls, stamp):
        """Se il file e' rovinato (spegnimento improvviso) lo ricrea, invece di far fallire ogni scansione."""
        try:
            return cls(stamp)
        except sqlite3.OperationalError as e:  # occupato o disco pieno: non e' rovinato, non lo cancello
            debug(f"memoria dei file non disponibile: {e}")
            return None
        except sqlite3.DatabaseError as e:
            debug(f"memoria dei file gia' controllati illeggibile, la ricreo: {e}")
        try:
            (APP_DIR / "puliti2.db").unlink()
            return cls(stamp)
        except (OSError, sqlite3.Error) as e:
            debug(f"memoria dei file non disponibile: {e}")
            return None

    def prepare(self, stamp):
        self.db.execute("CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, size INT, mtime INT, ctime INT, "
                        "md5 TEXT, sha1 TEXT, sha256 TEXT, scanned REAL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS content(sha256 TEXT PRIMARY KEY, scanned REAL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS info(stamp TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS partial(sha256 TEXT PRIMARY KEY)")
        self.db.execute("CREATE TABLE IF NOT EXISTS secondo(sha256 TEXT PRIMARY KEY, scanned REAL)")
        row = self.db.execute("SELECT stamp FROM info").fetchone()
        if row != (stamp,):  # versione nuova del programma: si ricontrolla tutto
            self.db.execute("DELETE FROM files")
            self.db.execute("DELETE FROM content")
            self.db.execute("DELETE FROM partial")
            self.db.execute("DELETE FROM secondo")
            self.db.execute("DELETE FROM info")
            self.db.execute("INSERT INTO info VALUES (?)", (stamp,))
        self.db.commit()

    def _one(self, query, args):
        try:
            with self.lock:
                return self.db.execute(query, args).fetchone()
        except (sqlite3.Error, UnicodeError):
            return None

    def unchanged(self, path, key):
        """Impronte del file se e' invariato e analizzato di recente, altrimenti None."""
        row = self._one("SELECT size, mtime, ctime, md5, sha1, sha256, scanned FROM files WHERE path=?", (path,))
        if row and tuple(row[:3]) == key and row[6] > self.limit:
            return row[3:6]
        return None

    def known_content(self, sha):
        row = self._one("SELECT scanned FROM content WHERE sha256=?", (sha,))
        return row[0] if row and row[0] > self.limit else None

    def is_partial(self, sha):
        return self._one("SELECT 1 FROM partial WHERE sha256=?", (sha,)) is not None

    def mark_partial(self, sha):
        try:
            with self.lock:
                self.db.execute("INSERT OR REPLACE INTO partial VALUES (?)", (sha,))
        except sqlite3.Error:
            pass

    def second_done(self, sha):
        """True se anche il secondo motore ha gia' controllato questo contenuto, di recente."""
        row = self._one("SELECT scanned FROM secondo WHERE sha256=?", (sha,))
        return bool(row and row[0] > self.limit)

    def mark_second(self, sha):
        try:
            with self.lock:
                self.db.execute("INSERT OR REPLACE INTO secondo VALUES (?,?)", (sha, time.time()))
                self.pending += 1
                if self.pending >= 500:
                    self.db.commit()
                    self.pending = 0
        except sqlite3.Error:
            pass

    def add(self, path, key, hashes, scanned):
        try:
            with self.lock:
                self.db.execute("INSERT OR REPLACE INTO files VALUES (?,?,?,?,?,?,?,?)",
                                (path, *key, *hashes, scanned))
                self.db.execute("INSERT OR REPLACE INTO content VALUES (?,?)", (hashes[2], scanned))
                self.pending += 1
                if self.pending >= 500:
                    self.db.commit()
                    self.pending = 0
        except (sqlite3.Error, UnicodeError):
            pass

    def close(self):
        with self.lock:
            try:
                self.db.commit()
            except sqlite3.Error as e:
                debug(f"memoria dei file: {e}")
            finally:
                self.db.close()


def is_stale(stamp, hours=24):
    try:
        return time.time() - time.mktime(time.strptime(stamp, "%Y-%m-%d %H:%M")) > hours * 3600
    except (ValueError, TypeError):
        return True


def fresh_paused(cfg):
    """True finche' il server delle firme non accetta altri download da questo computer."""
    try:
        return time.time() < float(cfg.get("fresh_pause") or 0)  # in secondi: nessuna data da rileggere
    except (TypeError, ValueError):
        return False


def engine_has_signatures():
    folder = engine_db_dir()
    return bool(folder) and any(p for pattern in ("main.c?d", "daily.c?d") for p in folder.glob(pattern))


# ----------------------------------------------------------------- quarantena
QUAR_INDEX = QUARANTINE_DIR / "index.json"
_quar_lock = threading.Lock()


def quar_load():
    try:
        return json.loads(QUAR_INDEX.read_text(encoding="utf-8"))
    except Exception:
        return []


def quar_save(items):
    write_atomic(QUAR_INDEX, json.dumps(items, indent=1))


def writable(path):
    """Toglie "sola lettura": e' un trucco usato da diversi virus, soprattutto sulle chiavette."""
    if os.name == "nt":
        try:
            os.chmod(path, stat.S_IWRITE)
        except OSError:
            pass


def is_protected(path):
    """File del sistema (su Windows la cartella Windows tranne Temp): non vengono mai spostati da soli."""
    if os.name != "nt":
        p = os.path.realpath(path)
        return not p.startswith("/usr/local/") and any(p.startswith(root + "/") for root in SYSTEM_ROOTS)
    root = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
    p = os.path.normcase(os.path.abspath(path))
    return p.startswith(root) and not p.startswith(root + "temp" + os.sep)


def quarantine_file(path, source, detail):
    """Sposta il file in quarantena (rinominato, senza estensione eseguibile) e lo registra."""
    with _quar_lock:
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        size = os.path.getsize(path)
        qid = uuid.uuid4().hex[:12]
        dest = QUARANTINE_DIR / f"{qid}.quarantena"
        writable(path)
        try:
            shutil.move(path, dest)
        except Exception:
            if dest.exists() and os.path.exists(path):
                writable(dest)
                try:
                    dest.unlink()  # copia parziale: l'originale non e' stato spostato
                except Exception:
                    pass
            raise
        try:
            os.chmod(dest, 0o600)
        except Exception:
            pass
        items = quar_load()
        try:
            sha = hash_sha256(dest)
        except OSError:
            sha = ""
        items.append(dict(id=qid, original=str(path), source=source, detail=detail,
                          date=time.strftime("%Y-%m-%d %H:%M"), size=size, sha256=sha))
        quar_save(items)
    suspects_remove(path)
    debug(f"[quarantena] isolato: {path} ({source}: {detail})")
    detection_add(path, source, detail, "in quarantena", stored=dest)
    return qid


def quar_restore(qid):
    with _quar_lock:
        items = quar_load()
        it = next((i for i in items if i["id"] == qid), None)
        if not it:
            raise RuntimeError("voce non trovata")
        src = QUARANTINE_DIR / f"{qid}.quarantena"
        dest = Path(it["original"])
        if dest.exists():
            raise FileExistsError(f"esiste gia' un file in {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            allow_add(hash_sha256(src))  # se lo ripristini, per il programma e' sicuro: non lo segnala piu'
        except OSError:
            pass
        shutil.move(src, dest)
        debug(f"[quarantena] ripristinato: {dest}")
        quar_save([i for i in items if i["id"] != qid])
    detection_add(it["original"], it["source"], it["detail"], "ripristinato da chi usa il computer",
                  stored=dest, kind="utente")
    return str(dest)


def quar_delete(qid):
    with _quar_lock:
        items = quar_load()
        try:
            (QUARANTINE_DIR / f"{qid}.quarantena").unlink()
        except FileNotFoundError:
            pass
        debug(f"[quarantena] eliminato: {qid}")
        quar_save([i for i in items if i["id"] != qid])


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


# ----------------------------------------------------------------- cronologia
HISTORY_FILE = APP_DIR / "cronologia.json"


def history_load():
    try:
        entries = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        for e in entries:  # gli aggiornamenti scritti prima della 12.3 avevano i conteggi: ora una scritta sola
            if e.get("kind") == "Aggiornamento" and not str(e.get("target", "")).startswith("definizioni"):
                e["target"] = "definizioni aggiornate" if e.get("riuscito", True) else "definizioni non aggiornate"
                e["files"] = 0
        return entries
    except Exception:
        return []


_history_lock = threading.Lock()


def history_add(entry, replace=None):
    try:
        with _history_lock:
            old = history_load()
            if replace:
                old = [e for e in old if not replace(e)]
            write_atomic(HISTORY_FILE, json.dumps((old + [entry])[-200:], indent=1))
    except (OSError, ValueError) as e:
        debug(f"cronologia: {e}")


def report_text(entries):
    out = [tr("RAPPORTO SCANSIONI - Mio Antivirus"), ""]
    for e in reversed(entries):
        out.append(f"{e['date']}  {tr(e['kind'])}  ({tr(e['target'])})")
        if e["kind"] == "Aggiornamento":
            out += [tr(f"  Durata: {fmt_time(e['seconds'])}"), ""]
            continue
        out.append(tr(f"  File controllati: {e['files']:,}  -  segnalati: {len(e['threats'])}  -  "
                      f"in quarantena: {e['quarantined']}  -  durata: {fmt_time(e['seconds'])}"))
        for t in e["threats"]:
            out.append(f"    * {t['path']}  |  {tr(t['detail'])}  |  {tr(t['status'])}")
        out.append("")
    return "\n".join(out)


# ----------------------------------------------------------------- integrazione con Windows
INSTANCE_PORT = 47831  # serve ad avere una sola copia aperta e a passarle i file dal tasto destro


def register_windows():
    """Aggiunge la voce nel tasto destro e l'avvio con il computer (solo per l'utente corrente)."""
    if os.name != "nt":
        register_unix()
        return
    try:
        import winreg
        exe = Path(sys.executable).with_name("pythonw.exe")
        exe = exe if exe.exists() else Path(sys.executable)
        base = f'"{exe}" "{BASE_FILE}"'
        hkcu = winreg.HKEY_CURRENT_USER
        for kind in ("*", "Directory", "Drive"):
            key = rf"Software\Classes\{kind}\shell\MioAntivirus"
            with winreg.CreateKey(hkcu, key) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, tr("Scansiona con Mio Antivirus"))
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, str(exe))
            with winreg.CreateKey(hkcu, key + r"\command") as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, base + ' --scan "%1"')
        with winreg.CreateKey(hkcu, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            winreg.SetValueEx(k, "MioAntivirus", 0, winreg.REG_SZ, base + " --tray")
    except Exception as e:
        debug(f"integrazione Windows: {e!r}")


def acquire_instance():
    server = socket.socket()
    try:
        if os.name != "nt":  # altrimenti, appena chiuso, per un minuto non si potrebbe riaprire
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", INSTANCE_PORT))
        server.listen(20)
        sys._mio_istanza = server  # se una versione scaricata si rompe a meta' avvio, chi l'ha aperta la chiude
        return server
    except OSError:
        server.close()
        return None


def send_to_running(message):
    try:
        with socket.create_connection(("127.0.0.1", INSTANCE_PORT), timeout=5) as s:
            s.sendall(message.encode("utf-8"))
        return True
    except OSError:
        return False


TRAY_COLORS = {"verde": (34, 160, 90, 255), "giallo": (245, 190, 0, 255), "rosso": (220, 38, 38, 255)}
HOME_COLORS = {"verde": "#16a34a", "giallo": "#d97706", "rosso": "#dc2626"}


def tray_image(level):
    """Lo scudo vicino all'orologio: verde con la spunta, giallo col punto esclamativo, rosso con la croce."""
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(32, 4), (58, 14), (54, 42), (32, 60), (10, 42), (6, 14)], fill=TRAY_COLORS[level])
    white, dark = (255, 255, 255, 255), (45, 35, 0, 255)
    if level == "giallo":
        d.rectangle([28, 15, 36, 38], fill=dark)
        d.rectangle([28, 43, 36, 50], fill=dark)
    elif level == "rosso":
        d.line([(22, 21), (42, 41)], fill=white, width=7)
        d.line([(42, 21), (22, 41)], fill=white, width=7)
    else:
        d.line([(20, 32), (29, 42), (45, 22)], fill=white, width=6)
    return img


def make_tray(q):
    """Icona vicino all'orologio. Ritorna None se i componenti non sono disponibili."""
    try:
        import pystray
        img = tray_image("verde")

        def cmd(name):
            return lambda *_: q.put(("cmd", name, None))
        menu = pystray.Menu(pystray.MenuItem(tr("Apri"), cmd("show"), default=True),
                            pystray.MenuItem(tr("Scansione rapida"), cmd("quick")),
                            pystray.MenuItem(tr("Ferma scansione"), cmd("stop")),
                            pystray.MenuItem(tr("Esci"), cmd("quit")))
        title = tr("Mio Antivirus - protezione attiva")
        if os.name == "nt":
            icon = pystray.Icon("MioAntivirus", img, title, menu)
            icon.run_detached()
        elif MAC:
            if subprocess.run(helper_command("--prova-icona"), timeout=60, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode:
                return None
            import AppKit
            icon = pystray.Icon("MioAntivirus", img, title, menu,
                                darwin_nsapplication=AppKit.NSApplication.sharedApplication())
            icon.run_detached(setup=lambda i: None)
            icon.visible = True  # dal filo principale, come vuole macOS
        else:
            icon = pystray.Icon("MioAntivirus", img, title, menu)
            threading.Thread(target=icon.run, daemon=True).start()
        return icon
    except Exception as e:
        debug(f"icona: {e!r}")
        return None


# ----------------------------------------------------------------- strumenti
PS_UTF8 = "try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}\n"


def run_ps(script, env=None, timeout=90):
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_UTF8 + script],
                       capture_output=True, encoding="utf-8-sig", errors="replace", timeout=timeout,
                       creationflags=NO_WINDOW, env=dict(os.environ, **(env or {})))
    return r.stdout


def signatures(paths):
    """percorso -> True se la firma digitale e' valida (controllo a gruppi)."""
    out = {}
    if os.name != "nt":
        return out
    paths = [p for p in dict.fromkeys(paths) if p and os.path.isfile(p)]
    for i in range(0, len(paths), 60):
        try:
            txt = run_ps('$env:MIO_LIST -split "`n" | ForEach-Object { '
                         '"$((Get-AuthenticodeSignature -LiteralPath $_).Status)|$_" }',
                         {"MIO_LIST": "\n".join(paths[i:i + 60])})
        except Exception as e:
            debug(f"firme: {e}")
            continue
        for line in txt.splitlines():
            status, _, path = line.partition("|")
            out[path.strip()] = status.strip() == "Valid"
    return out


def process_list():
    """(pid, nome, percorso) dei programmi in esecuzione."""
    if os.name != "nt":
        return [(pid, os.path.basename(exe), exe) for pid, exe in sorted(running_exes().items()) if os.path.isfile(exe)]
    import csv
    txt = run_ps("Get-Process | Where-Object { $_.Path } | Select-Object Id,ProcessName,Path | "
                 "ConvertTo-Csv -NoTypeInformation")
    return [(int(r["Id"]), r["ProcessName"], r["Path"]) for r in csv.DictReader(io.StringIO(txt))]


def security_checks():
    """Lista di (controllo, ok, dettaglio) sulle difese del computer."""
    if os.name != "nt":
        return unix_security_checks()
    txt = run_ps(r"""
$ErrorActionPreference = 'SilentlyContinue'
"fw=" + @(Get-NetFirewallProfile | Where-Object { $_.Enabled -eq 'False' }).Count
"av=" + (Get-MpComputerStatus).RealTimeProtectionEnabled
"uac=" + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
$u = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($u.InstalledOn) { "upd=" + $u.InstalledOn.ToString('yyyy-MM-dd') }
"hosts=" + @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }).Count
""", timeout=120)
    v = dict(line.strip().split("=", 1) for line in txt.splitlines() if "=" in line)
    out = []
    if "fw" in v:
        out.append(("Firewall", v["fw"] == "0", "attivo" if v["fw"] == "0" else "disattivato in almeno un profilo"))
    if v.get("av"):
        ok = v["av"] == "True"
        out.append(("Protezione in tempo reale di Windows", ok, "attiva" if ok else "disattivata"))
    if v.get("uac"):
        ok = v["uac"] == "1"
        out.append(("Controllo account utente", ok, "attivo" if ok else "disattivato"))
    if v.get("upd"):
        try:
            days = int((time.time() - time.mktime(time.strptime(v["upd"], "%Y-%m-%d"))) / 86400)
            out.append(("Aggiornamenti di Windows", days <= 45, f"ultimo il {v['upd']} ({days} giorni fa)"))
        except ValueError:
            pass
    if "hosts" in v:
        n = int(v["hosts"])
        out.append(("File hosts", n == 0, "non modificato" if n == 0 else f"{n} righe aggiunte: controlla"))
    return out


def is_link(path):
    """Collegamenti e giunzioni: non vanno mai attraversati quando si cancella."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return os.path.islink(path) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def temp_files(folder, hours=24):
    """File temporanei vecchi: (percorso, dimensione)."""
    limit = time.time() - hours * 3600
    out = []
    for root, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if not is_link(os.path.join(root, d))]
        for n in names:
            p = os.path.join(root, n)
            try:
                st = os.lstat(p)
                if os.name != "nt" and (st.st_uid != os.getuid() or not stat.S_ISREG(st.st_mode)):
                    continue  # la cartella temporanea e' di tutti: solo i tuoi file normali
                if st.st_mtime < limit and not is_link(p):
                    out.append((p, st.st_size))
            except OSError:
                continue
    return out


# ----------------------------------------------------------------- aggiornamento del programma (firmato)
BASE_FILE = Path(os.environ.get("MIO_BASE") or __file__).resolve()  # il file installato
UPDATE_CONF = BASE_FILE.with_name("aggiornamenti.json")             # indirizzo e chiave pubblica
UPDATE_DIR = APP_DIR / "app"
RESTART_FILE = APP_DIR / "riavvio.json"             # per quale versione ci si e' gia' riavviati
BAD_FILE = APP_DIR / "versione_difettosa.txt"       # una versione scaricata che non parte non si riprova
PROGRAM_CHECK_GAP = 60      # secondi: riaprendo la finestra non si ricontrolla piu' spesso di cosi'
PROGRAM_CHECK_HOURS = 2     # ogni quante ore si ricontrolla mentre il programma e' acceso
RESTART_DELAY = 2500        # millisecondi: il tempo di leggere perche' si chiude


def version_tuple(v):
    return tuple(int(x) for x in str(v).split("."))


def signature_ok(message, sig_hex, n_hex, e=65537):
    """Verifica una firma RSA con SHA-256: solo chi ha la chiave privata puo' pubblicare versioni."""
    n = int(n_hex, 16)
    size = (n.bit_length() + 7) // 8
    if size < 256:
        return False
    digest = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    value = pow(int(sig_hex, 16), e, n)
    return value.to_bytes(size, "big") == expected


def verify_release(manifest, code, conf):
    sha = hashlib.sha256(code).hexdigest()
    return (sha == manifest["sha256"] and
            signature_ok(f"{manifest['version']}\n{sha}".encode(), manifest["sig"], conf["n"]))


def downloaded_version():
    """Percorso di una versione piu' nuova, scaricata e con firma valida; altrimenti None."""
    try:
        conf = json.loads(UPDATE_CONF.read_text(encoding="utf-8"))
        manifest = json.loads((UPDATE_DIR / "versione.json").read_text(encoding="utf-8"))
        path = UPDATE_DIR / "mio_antivirus.py"
        if version_tuple(manifest["version"]) > version_tuple(APP_VERSION) and \
                manifest["version"] != bad_version() and verify_release(manifest, path.read_bytes(), conf):
            return path
    except Exception:
        pass
    return None


def bad_version():
    try:
        return BAD_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def mark_bad_version():
    """La versione scaricata non e' partita: la segno, cosi' non viene riscaricata e riprovata all'infinito."""
    try:
        write_atomic(BAD_FILE, json.loads((UPDATE_DIR / "versione.json").read_text(encoding="utf-8"))["version"])
    except Exception as e:
        debug(f"versione difettosa non segnata: {e!r}")


def pending_version():
    """Numero della versione piu' nuova gia' scaricata, che parte al prossimo avvio; altrimenti None."""
    if not downloaded_version():
        return None
    try:
        return json.loads((UPDATE_DIR / "versione.json").read_text(encoding="utf-8"))["version"]
    except (OSError, ValueError, KeyError):
        return None


def restart_note():
    try:
        return dict(json.loads(RESTART_FILE.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return {}


def start_again(args):
    """Apre una copia nuova del programma installato, che passa la mano alla versione scaricata."""
    exe = Path(sys.executable).with_name("pythonw.exe")
    exe = exe if exe.exists() else Path(sys.executable)
    env = dict(os.environ, MIO_RIAVVIO="1")
    env.pop("MIO_BASE", None)  # con questa la copia nuova salterebbe la versione scaricata
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return subprocess.Popen([str(exe), str(BASE_FILE), *args], env=env, cwd=str(BASE_FILE.parent),
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=flags, start_new_session=os.name != "nt")


def fetch_update():
    """Scarica la versione nuova se esiste. Ritorna il numero di versione oppure None."""
    try:
        conf = json.loads(UPDATE_CONF.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None  # aggiornamento del programma non configurato

    def get(url):
        if not url.startswith("https://"):
            raise ValueError("serve un indirizzo https")
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
            return r.read()
    try:
        manifest = json.loads(get(conf["url"]))
        ready = pending_version() or APP_VERSION  # gia' scaricata, aspetta il riavvio
        if version_tuple(manifest["version"]) <= version_tuple(ready) or manifest["version"] == bad_version():
            return None
        code = get(manifest["url"])
        if not verify_release(manifest, code, conf):
            debug("aggiornamento programma: firma non valida")
            return None
        write_atomic(UPDATE_DIR / "mio_antivirus.py", code)
        write_atomic(UPDATE_DIR / "versione.json", json.dumps(manifest))
        return manifest["version"]
    except Exception as e:
        debug(f"aggiornamento programma: {e!r}")
        offline = isinstance(e, (urllib.error.URLError, TimeoutError, ConnectionError)) \
            and not isinstance(e, urllib.error.HTTPError)
        return False if offline else None  # False: internet non c'e' ancora, si riprova tra poco


# ----------------------------------------------------------------- memoria del PC, tema, difese di Windows
def total_ram_gb():
    if os.name != "nt":
        try:
            return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
        except (ValueError, OSError, AttributeError):
            return 16.0
    try:
        import ctypes

        class Status(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + \
                       [(n, ctypes.c_ulonglong) for n in ("total", "a", "b", "c", "d", "e", "f")]
        st = Status()
        st.length = ctypes.sizeof(st)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
        return st.total / 1024 ** 3
    except Exception:
        return 16.0


def windows_dark_mode():
    if os.environ.get("MIO_DARK"):
        return True
    if os.name != "nt":
        if MAC:
            return output_of(["defaults", "read", "-g", "AppleInterfaceStyle"], timeout=5).strip() == "Dark"
        return "dark" in output_of(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"], timeout=5)
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            return winreg.QueryValueEx(k, "AppsUseLightTheme")[0] == 0
    except OSError:
        return False


def run_admin(script):
    """Esegue un comando PowerShell chiedendo la conferma di amministratore."""
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    run_ps("Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "
           f"'-NoProfile','-EncodedCommand','{enc}'", timeout=180)


_DNS_COMMON = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'MioAntivirus'
New-Item -ItemType Directory -Force $dir | Out-Null
$bak = Join-Path $dir 'dns.json'
$reg = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'
"""
DNS_ON = _DNS_COMMON + r"""
$cards = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
if (-not (Test-Path $bak)) {
    @($cards | ForEach-Object { [pscustomobject]@{ guid = "$($_.InterfaceGuid)"
        dns = "$((Get-ItemProperty ($reg + $_.InterfaceGuid)).NameServer)" } }) | ConvertTo-Json | Set-Content $bak
}
$cards | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses '9.9.9.9','149.112.112.112','2620:fe::fe','2620:fe::9' }
"""
DNS_OFF = _DNS_COMMON + r"""
$saved = @()
if (Test-Path $bak) { $saved = @(Get-Content $bak -Raw | ConvertFrom-Json) }
Get-NetAdapter -Physical | ForEach-Object {
    $card = $_
    $old = $saved | Where-Object { $_.guid -eq "$($card.InterfaceGuid)" }
    Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ResetServerAddresses
    if ($old.dns) { Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ServerAddresses ($old.dns -split '[ ,]+') }
}
Remove-Item $bak -ErrorAction SilentlyContinue
"""


def web_protection_on():
    out = run_ps("(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | "
                 "Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses")
    return "9.9.9.9" in out.split()


def folder_protection_on():
    return run_ps("(Get-MpPreference).EnableControlledFolderAccess").strip() == "1"


# ----------------------------------------------------------------- estensioni del browser e rete
def browser_roots():
    home = Path.home()
    if os.name == "nt":
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        return [("Chrome", local / "Google/Chrome/User Data"), ("Edge", local / "Microsoft/Edge/User Data"),
                ("Brave", local / "BraveSoftware/Brave-Browser/User Data")]
    if MAC:
        base = home / "Library" / "Application Support"
        return [("Chrome", base / "Google/Chrome"), ("Edge", base / "Microsoft Edge"),
                ("Brave", base / "BraveSoftware/Brave-Browser"), ("Chromium", base / "Chromium"),
                ("Vivaldi", base / "Vivaldi")]
    base = home / ".config"
    return [("Chrome", base / "google-chrome"), ("Edge", base / "microsoft-edge"),
            ("Brave", base / "BraveSoftware/Brave-Browser"), ("Chromium", base / "chromium"),
            ("Chromium", home / "snap/chromium/common/chromium"), ("Vivaldi", base / "vivaldi"),
            ("Chrome", home / ".var/app/com.google.Chrome/config/google-chrome")]


def extension_name(folder, manifest):
    name = str(manifest.get("name", folder.parent.name))
    if name.startswith("__MSG_"):
        key = name[6:-2].lower()
        try:
            msgs = json.loads((folder / "_locales" / manifest.get("default_locale", "en") /
                               "messages.json").read_text(encoding="utf-8-sig"))
            name = next(v["message"] for k, v in msgs.items() if k.lower() == key)
        except Exception:
            name = folder.parent.name
    return name


def browser_extensions():
    """(browser, nome, rischio, permessi) delle estensioni installate."""
    out = []
    for (browser, _), folder in extension_folders().items():
        info = extension_info(folder)
        if info:
            out.append((browser, *info))
    order = {"Alto": 0, "Medio": 1, "Basso": 2}
    return sorted(out, key=lambda r: (order[r[2]], r[1].lower()))


def network_connections():
    """(pid, nome e indirizzo remoto, percorso) delle connessioni internet attive."""
    if os.name != "nt":
        return unix_connections()
    import csv
    procs = {pid: (name, path) for pid, name, path in process_list()}
    txt = run_ps("Get-NetTCPConnection -State Established | Select-Object OwningProcess,RemoteAddress,RemotePort "
                 "| ConvertTo-Csv -NoTypeInformation")
    out, seen = [], set()
    for r in csv.DictReader(io.StringIO(txt)):
        pid, addr = int(r["OwningProcess"]), r["RemoteAddress"]
        if addr in ("127.0.0.1", "::1") or (pid, addr) in seen:
            continue
        seen.add((pid, addr))
        name, path = procs.get(pid, ("(sistema)", ""))
        out.append((pid, f"{name}  \u2192  {addr}:{r['RemotePort']}", path))
    return out


# ----------------------------------------------------------------- file "sentinella" contro i ransomware
CANARY_NAMES = ("contratto_importante.docx", "conti_2026.xlsx", "foto_famiglia.jpg")
CANARY_TEXT = b"File sentinella di Mio Antivirus: non modificare. Serve a scoprire i programmi che cifrano i file.\n"


def canary_remove():
    """Cancella i file sentinella creati dalle versioni precedenti (solo se sono ancora i nostri)."""
    try:
        for n in CANARY_NAMES:
            f = canary_folder() / n
            if f.is_file() and f.read_bytes() == CANARY_TEXT:
                f.unlink()
        canary_folder().rmdir()
    except OSError:
        pass


def canary_folder():
    return Path.home() / "Documents" / "_sentinella_antivirus"


# ----------------------------------------------------------------- rimozione completa
PENDING_FILE = APP_DIR / "da_isolare_2.json"


def zip_hit(path, index):
    """(nome, impronta) del primo file dentro lo zip che e' tra le minacce note, altrimenti None."""
    try:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist()[:500]:
                if not 0 < info.file_size <= 50 * 1024 * 1024 or info.flag_bits & 1:
                    continue  # vuoto, troppo grande o protetto da password
                data = z.read(info)
                for algorithm in (hashlib.sha256, hashlib.sha1, hashlib.md5):
                    h = algorithm(data).hexdigest()
                    if h in index:
                        return info.filename, h
    except Exception as e:
        debug(f"zip {path}: {e}")
    return None


def same_path(a, b):
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def running_exes():
    """pid -> percorso dell'eseguibile dei processi in esecuzione."""
    out = {}
    if os.name != "nt" and MAC:
        for line in output_of(["ps", "-axo", "pid=,comm="]).splitlines():
            pid, _, exe = line.strip().partition(" ")
            if pid.isdigit() and exe.strip().startswith("/"):
                out[int(pid)] = exe.strip()
        return out
    if os.name != "nt":
        for p in Path("/proc").glob("[0-9]*"):
            try:
                out[int(p.name)] = os.readlink(p / "exe")
            except OSError:
                continue
        return out
    try:
        import ctypes
        from ctypes import wintypes
        k32, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                   ctypes.POINTER(wintypes.DWORD)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        pids, needed = (wintypes.DWORD * 8192)(), wintypes.DWORD()
        buf = ctypes.create_unicode_buffer(32768)
        psapi.EnumProcesses(pids, ctypes.sizeof(pids), ctypes.byref(needed))
        for pid in pids[:needed.value // ctypes.sizeof(wintypes.DWORD)]:
            handle = k32.OpenProcess(0x1000, False, pid)  # solo informazioni di base
            if not handle:
                continue
            size = wintypes.DWORD(32768)
            if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                out[pid] = buf.value
            k32.CloseHandle(handle)
    except Exception as e:
        debug(f"elenco processi: {e}")
    return out


def kill_processes_for(path):
    """Chiude i programmi avviati da questo file."""
    n = 0
    for pid, exe in running_exes().items():
        if pid != os.getpid() and same_path(exe, path):
            try:
                os.kill(pid, signal.SIGTERM)
                n += 1
            except OSError as e:
                debug(f"chiusura processo {pid}: {e}")
    return n


def disable_autostart_for(path):
    """Toglie dall'avvio automatico le voci dell'utente che puntano a un file messo in quarantena."""
    done = []
    if os.name == "nt":
        wanted = os.path.normcase(os.path.abspath(path))
        for item in registry_autostart() + folder_autostart():
            if item["where"] != "Utente" or item["name"] == OWN_ENTRY:
                continue
            try:
                command = os.path.expandvars(autostart_command(item))
                if wanted in os.path.normcase(command) and disable_startup(item):
                    done.append(item["name"])
            except Exception as e:
                debug(f"avvio automatico {item['name']}: {e!r}")
        return done
    wanted = str(path)
    for item in unix_autostart():
        if not item["active"] or item["where"] != "Utente" or item["name"] == OWN_ENTRY:
            continue
        try:
            if (wanted in item["command"] or shlex.quote(wanted) in item["command"]) and disable_startup(item):
                done.append(item["name"])
        except Exception as e:
            debug(f"avvio automatico {item['name']}: {e!r}")
    return done


def pending_load():
    try:
        return json.loads(PENDING_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def pending_save(items):
    try:
        write_atomic(PENDING_FILE, json.dumps(items))
    except OSError as e:
        debug(f"in attesa: {e}")


# ----------------------------------------------------------------- file sospetti (segnalati ma non isolati)
SUSPECTS_FILE = APP_DIR / "sospetti.json"
_suspects_lock = threading.Lock()


def suspects_load():
    """Segnalazioni ancora da decidere. I file che non esistono piu' spariscono da soli."""
    try:
        items = json.loads(SUSPECTS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []
    return [i for i in items if os.path.isfile(i["path"])]


def _suspects_save(items):
    try:
        write_atomic(SUSPECTS_FILE, json.dumps(items, indent=1))
    except OSError as e:
        debug(f"file sospetti: {e}")


def suspects_add(path, source, detail, note):
    with _suspects_lock:
        items = suspects_load()
        items = [i for i in items if i["path"] != str(path)]
        items.append(dict(path=str(path), source=source, detail=detail, note=note,
                          date=time.strftime("%Y-%m-%d %H:%M")))
        _suspects_save(items)
    detection_add(path, source, detail, f"sospetto ({note})" if note else "sospetto")


def suspects_remove(path):
    with _suspects_lock:
        _suspects_save([i for i in suspects_load() if i["path"] != str(path)])


def quar_sha(item):
    """Impronta di un file in quarantena (le voci di prima della 11.1 non l'hanno scritta)."""
    if item.get("sha256"):
        return item["sha256"]
    try:
        return hash_sha256(QUARANTINE_DIR / f"{item['id']}.quarantena")
    except OSError:
        return ""


# ----------------------------------------------------------------- rilevamenti segnalati in automatico
# Per correggere i falsi allarmi: per ogni file sospetto o messo in quarantena al creatore arriva una scheda
# con l'impronta e pochi dati. Il file non parte mai, e nemmeno il percorso o il nome utente.
DETECT_QUEUE_FILE = APP_DIR / "rilevamenti_da_inviare.json"
DETECT_SENT_FILE = APP_DIR / "rilevamenti_inviati.json"
DETECT_KEEP = 200          # schede in attesa, al massimo
DETECT_PER_REPORT = 25     # schede per invio
DETECT_PER_DAY = 20        # invii in un giorno, al massimo
DAILY_AFTER = 300          # la segnalazione del giorno parte dopo qualche minuto, ad avvio concluso
# di questi la scheda porta il nome intero; degli altri file solo il tipo (il nome puo' essere personale)
PROGRAM_TYPES = {".exe", ".dll", ".sys", ".msi", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi", ".pyd", ".ax"}
_detect_lock = threading.Lock()


def shared_name(path):
    name = re.split(r"[\\/]", str(path))[-1]
    deceptive = DECEPTIVE_RE.search(name)
    if deceptive:
        return f"*.{deceptive.group(1)}.{deceptive.group(2)}".lower()
    ext = os.path.splitext(name)[1].lower()
    if ext not in PROGRAM_TYPES:
        return "*" + ext[:12]
    user = Path.home().name
    if len(user) >= 3:
        name = re.sub(re.escape(user), "~", name, flags=re.I)
    return name[:80]


def shared_place(path):
    """In che genere di cartella sta il file, senza il percorso."""
    p = str(path).replace("/", "\\")
    low = p.lower()
    for part, label in (("\\downloads\\", "Download"), ("\\desktop\\", "Desktop"),
                        ("\\temp\\", "file temporanei"), ("\\documents\\", "Documenti")):
        if part in low:
            return label
    program = re.match(r"[a-z]:\\program files(?: \(x86\))?\\([^\\]+)\\", p, re.I)
    if program:
        return "Programmi\\" + program.group(1)[:40]
    if re.match(r"[a-z]:\\windows\\", low):
        return "Windows"
    if "\\appdata\\" in low:
        return "dati dei programmi"
    if re.match(r"[a-z]:", low) and not low.startswith(os.environ.get("SystemDrive", "C:").lower()):
        return "altro disco"
    if os.name != "nt" and re.match(r"[/~]", str(path)):
        return unix_place(str(path))
    return "altro"


def unix_place(path):
    low = path.lower()
    for part, label in (("/scaricati/", "Download"), ("/scrivania/", "Desktop"), ("/tmp/", "file temporanei"),
                        ("/documenti/", "Documenti")):
        if part in low:
            return label
    program = re.match(r"/(?:applications|opt|snap)/([^/]+)/", low)
    if program:
        return "Programmi/" + path.split("/")[2][:40]
    if low.startswith(("/media/", "/run/media/", "/mnt/", "/volumes/")):
        return "altro disco"
    if is_protected(path):
        return "sistema"
    if "/." in low or "/library/" in low:
        return "dati dei programmi"
    return "altro"


# un percorso: comincia con un disco, con ~ o con \\\\server (gli indirizzi https:// non lo sono)
_PATH_START = r"(?:(?<![A-Za-z])[A-Za-z]:(?!//)(?=[\\/])|~(?=[\\/])|(?<![\\\w~:])\\\\(?=\w))"
_NEXT_PATH = r"(?:[A-Za-z]:|~)[\\/]"
if os.name != "nt":  # su Linux e macOS i percorsi cominciano con /
    _PATH_START = _PATH_START[:-1] + r"|(?<![\w/~:.\\])/(?=[\w.]))"
    _NEXT_PATH = r"(?:(?:[A-Za-z]:|~)?[\\/])"
_QUOTED_PATH = re.compile(r"(?<=['\"])" + _PATH_START + r".*?(?=['\"](?:[\s,):\]]|$))")
_PLAIN_PATH = re.compile(_PATH_START + r".*?(?= ->| \u2192 |: |\"| \([^()\\/]*: |, " + _NEXT_PATH + r"|\s*$)")


def anonymous_path(path):
    """Di un percorso restano il genere di cartella e il tipo di file (il nome solo per programmi e librerie)."""
    low = path.replace("/", "\\").lower()
    bare = path.rstrip("\\/")
    name = re.split(r"[\\/]", bare)[-1]
    if "\\.mio_antivirus\\" in low or "\\mioantivirus\\" in low or "\\mio-antivirus\\" in low:
        return name  # file del programma stesso
    if not os.path.splitext(name)[1]:
        return f"<{shared_place(bare + (chr(92) if os.name == 'nt' else '/'))}>"
    return f"<{shared_place(path)}\\{shared_name(path)}>"


def anonymous_log(text):
    """Per la segnalazione che parte da sola: via gli avvisi a schermo e i nomi di documenti e cartelle."""
    out = []
    for line in text.splitlines():
        if "[avviso]" in line:  # le frasi mostrate a schermo citano i file per nome
            continue
        line = re.sub(r"Minaccia nell'archivio: .*?(?=  \[|\)| \||$)", "Minaccia nell'archivio", line)
        line = _QUOTED_PATH.sub(lambda m: anonymous_path(m.group()), line)
        out.append(_PLAIN_PATH.sub(lambda m: anonymous_path(m.group()), line))
    return "\n".join(out)


def shared_detail(detail):
    """Il motivo, senza nomi di file presi da dentro gli archivi."""
    inside = "Minaccia nell'archivio: "
    if detail.startswith(inside):
        return inside + "*" + os.path.splitext(detail)[1].lower()[:12]
    return private(detail)[:200]


def version_string(data, key):
    needle = key.encode("utf-16-le") + b"\0\0"
    start = data.find(needle)
    if start < 6:
        return ""
    length = int.from_bytes(data[start - 4:start - 2], "little")  # lunghezza del valore, in caratteri
    value = (start + len(needle) + 3) & ~3
    text = data[value:value + 2 * min(length, 200)].decode("utf-16-le", "replace")
    return " ".join(text.split("\0")[0].split())[:80]


def version_info(path):
    """(azienda, prodotto, descrizione) scritti dentro un programma di Windows; "" dove non c'e' niente.
    Il file viene solo letto, mai eseguito."""
    empty = ("", "", "")
    try:
        with open(path, "rb") as f:
            def at(offset, size):
                f.seek(offset)
                block = f.read(size)
                if len(block) != size:
                    raise ValueError("file troncato")
                return block

            def number(offset, size=4):
                return int.from_bytes(at(offset, size), "little")

            if at(0, 2) != b"MZ":
                return empty
            pe = number(0x3C)
            if at(pe, 4) != b"PE\0\0":
                return empty
            sections, optional = number(pe + 6, 2), number(pe + 20, 2)
            header = pe + 24
            # la voce delle risorse, nell'elenco in fondo all'intestazione
            resources = number(header + (112 if number(header, 2) == 0x20B else 96) + 16)
            if not resources:
                return empty
            table = at(header + optional, 40 * min(sections, 96))

            def offset_of(address):
                for i in range(0, len(table), 40):
                    virtual_size, virtual, raw_size, raw = struct.unpack_from("<IIII", table, i + 8)
                    if virtual <= address < virtual + max(virtual_size, raw_size):
                        return raw + address - virtual
                raise ValueError("indirizzo fuori dal file")

            root = offset_of(resources)

            def entries(where):
                named, ids = struct.unpack("<HH", at(root + where + 12, 4))
                for n in range(min(named + ids, 64)):
                    yield struct.unpack("<II", at(root + where + 16 + 8 * n, 8))

            node = next(t for key, t in entries(0) if key == 16 and t & 0x80000000)  # 16 = versione
            for _level in range(2):  # nome, poi lingua
                if node & 0x80000000:
                    node = next(t for _key, t in entries(node & 0x7FFFFFFF))
            address, size = struct.unpack("<II", at(root + node, 8))
            data = at(offset_of(address), min(size, 65536))
    except (OSError, ValueError, OverflowError, StopIteration, struct.error):
        return empty
    return tuple(version_string(data, key) for key in ("CompanyName", "ProductName", "FileDescription"))


def shared_signature(path, firme):
    """Chi ha firmato un programma secondo Windows; "" per cio' che non e' un programma."""
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return ""
        if os.path.getsize(path) > SIGN_MAX or not firme.ready():
            return "non controllata"
        where, who = firma(path)
        return f"valida, di {who}" if where else "assente o non valida"
    except Exception as e:
        debug(f"[rilevamenti] firma non controllata: {e!r}")
        return "non controllata"


def detections_queue():
    try:
        return [r for r in json.loads(DETECT_QUEUE_FILE.read_text(encoding="utf-8")) if "chiave" in r]
    except (OSError, ValueError, TypeError):
        return []


def detections_save(items):
    write_atomic(DETECT_QUEUE_FILE, json.dumps(items[-DETECT_KEEP:], indent=1))


def detections_sent():
    out = dict(chiavi=[], giorno="", volte=0)
    try:
        out.update(json.loads(DETECT_SENT_FILE.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        pass
    return out


def detections_left_today():
    sent = detections_sent()
    return DETECT_PER_DAY - (sent["volte"] if sent["giorno"] == time.strftime("%Y-%m-%d") else 0)


def detection_add(path, source, detail, outcome, stored=None, kind="rilevato"):
    """Mette in coda la scheda di un rilevamento (stored: dove si trova ora il file, se e' stato spostato).
    "file" nella scheda serve solo qui, per leggere firma e nome del programma: non viene inviato."""
    try:
        if "eicar" in detail.lower():
            return  # il file di prova non interessa a nessuno
        content = stored or path
        sha = hash_sha256(content)
        if sha in verified_safe():
            return
        size = os.path.getsize(content)
        with _detect_lock:
            waiting = detections_queue()
            first = next((r for r in waiting if r["chiave"] == "rilevato:" + sha), None)
            if kind != "rilevato" and first:  # non ancora partita: aggiungo li' chi ha deciso cosa
                if outcome not in first["esito"]:
                    first["esito"] += "; poi " + outcome
            else:
                key = f"{kind}:{sha}"
                if key in detections_sent()["chiavi"]:
                    return
                waiting = [r for r in waiting if r["chiave"] != key]
                waiting.append(dict(chiave=key, sha256=sha, dimensione=size, nome=shared_name(path),
                                    luogo=shared_place(path), motore=source, motivo=shared_detail(detail),
                                    esito=outcome, quando=time.strftime("%Y-%m-%d %H:%M"), file=str(content)))
            detections_save(waiting)
    except Exception as e:  # una scheda mancata non deve mai fermare una scansione o la quarantena
        debug(f"[rilevamenti] scheda non preparata: {e!r}")


def detections_done(batch):
    with _detect_lock:
        keys = {r["chiave"] for r in batch}
        sent = detections_sent()
        today = time.strftime("%Y-%m-%d")
        sent["volte"] = sent["volte"] + 1 if sent["giorno"] == today else 1
        sent["giorno"] = today
        sent["chiavi"] = (sent["chiavi"] + sorted(keys))[-5000:]
        write_atomic(DETECT_SENT_FILE, json.dumps(sent))
        detections_save([r for r in detections_queue() if r["chiave"] not in keys])


def detections_clear():
    with _detect_lock:
        try:
            DETECT_QUEUE_FILE.unlink()
        except OSError:
            pass


def detections_backfill():
    """Anche cio' che era gia' in File sospetti e in quarantena, una volta sola."""
    for item in suspects_load():
        note = item.get("note", "")
        detection_add(item["path"], item["source"], item["detail"], f"sospetto ({note})" if note else "sospetto")
    for it in quar_load():
        detection_add(it["original"], it["source"], it["detail"], "in quarantena",
                      stored=QUARANTINE_DIR / f"{it['id']}.quarantena")


def detection_report(records, firme):
    """Il testo di una segnalazione automatica."""
    blocks = []
    for r in records:
        lines = [f"impronta: {r['sha256']}",
                 f"file: {r['nome']} | {fmt_size(r['dimensione'])} | cartella: {r['luogo']}",
                 f"motore: {r['motore']} | motivo: {r['motivo']}",
                 f"esito: {r['esito']} | {r['quando']}"]
        path = r.get("file", "")
        try:
            same = os.path.isfile(path) and hash_sha256(path) == r["sha256"]
        except OSError:
            same = False
        if same:  # se il file e' cambiato o sparito, non descrivo un altro file
            company, product, description = version_info(path)
            if company or product or description:
                lines.append(private(f"programma: {product or '?'} | azienda: {company or '?'} | "
                                     f"descrizione: {description or '?'}"))
            signature = shared_signature(path, firme)
            if signature:
                lines.append(private(f"firma: {signature}"))
        blocks.append("\n".join(lines))
    head = f"=== RILEVAMENTO AUTOMATICO ===\nMio Antivirus {APP_VERSION} | {platform.platform()} | "
    computer = private(f"computer: {cpu_name()} | {total_ram_gb():.0f} GB | {gpu_names()}")
    return head + f"schede: {len(records)}\n{computer}\n\n" + "\n---\n".join(blocks)


# ----------------------------------------------------------------- controlli automatici
AUTO_CHECKS = tuple(zip(ALWAYS_ON, ("Controllo download", "Controllo programmi", "Guardia avvio",
                                    "Guardia estensioni", "Controllo chiavette", "Scansione settimanale",
                                    "Guardia documenti", "Autodifesa")))
AUTO_POLL = 5  # secondi tra un'occhiata e l'altra
AUTO_IDLE_STOP = 90  # il motore dei controlli automatici si spegne dopo questi secondi senza lavoro
WATCH_DEPTH = 5  # livelli di sottocartelle guardati
WATCH_EXT = HASH_EXT - {".dat", ".bin"}  # i file di dati cambiano di continuo (giochi, programmi)
DOC_EXT = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf"}  # senza macro


def watched_folders():
    """Download e Desktop, anche se Windows li ha spostati (per esempio in OneDrive)."""
    wanted = [Path.home() / "Downloads", Path.home() / "Desktop"]
    if os.name != "nt":
        wanted = [user_dir("DOWNLOAD", "Downloads"), user_dir("DESKTOP", "Desktop")]
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                for value in ("Desktop", "{374DE290-123F-4565-9164-39C4925E467B}"):
                    try:
                        wanted.append(Path(os.path.expandvars(winreg.QueryValueEx(k, value)[0])))
                    except OSError:
                        pass
        except (ImportError, OSError) as e:
            debug(f"cartelle: {e!r}")
    folders = {}
    for d in wanted:
        if d.is_dir():
            folders.setdefault(os.path.normcase(os.path.abspath(d)), str(d))
    return list(folders.values())


class ArrivalWatcher:
    """Nota i file nuovi in alcune cartelle e li consegna quando hanno finito di essere scritti."""

    def __init__(self, folders):
        self.folders = folders
        self.seen = None  # percorso -> (dimensione, data) di cio' che c'era gia'
        self.pending = {}  # nuovi o cambiati, forse ancora in scrittura
        self.given = {}  # percorso -> quando l'ho consegnato l'ultima volta
        self.full = {}  # documento -> quando ha avuto l'ultimo controllo completo
        self.light = set()  # documenti consegnati ora a cui basta il confronto con gli elenchi

    def listing(self):
        found = {}
        stack = [(folder, 0) for folder in self.folders]
        while stack:
            folder, depth = stack.pop()
            try:
                with os.scandir(folder) as entries:
                    for e in entries:
                        try:
                            if e.is_symlink():
                                continue
                            if e.is_dir(follow_symlinks=False):
                                if depth < WATCH_DEPTH:
                                    stack.append((e.path, depth + 1))
                            else:
                                ext = os.path.splitext(e.name)[1].lower()
                                st = e.stat(follow_symlinks=False)
                                tiny = st.st_size in TEST_SIZE and ext not in SKIP_EXT | PARTIAL_EXT
                                if ((ext in WATCH_EXT or tiny) and 0 < st.st_size <= CLAM_MAX_SIZE
                                        and not getattr(st, "st_file_attributes", 0) & CLOUD_ONLY):
                                    found[e.path] = (st.st_size, st.st_mtime_ns)
                        except OSError:
                            continue
            except OSError:
                continue
        return found

    def poll(self, now=None):
        """File nuovi o cambiati e ormai completi (uguali per due giri di fila)."""
        now = time.time() if now is None else now
        current = self.listing()
        if self.seen is None:  # primo giro: prendo solo nota di cio' che c'e'
            self.seen = current
            return []
        ready = []
        self.light = set()
        for path, key in current.items():
            if self.seen.get(path) == key:
                self.pending.pop(path, None)
                continue
            if self.pending.get(path) != key:
                self.pending[path] = key
                continue
            if path in self.seen and now - self.given.get(path, 0) < 600:
                continue  # un file che cambia di continuo: al massimo una volta ogni 10 minuti
            try:
                with open(path, "rb"):
                    pass
            except OSError:
                continue  # ancora occupato: riprovo al prossimo giro
            del self.pending[path]
            if os.path.splitext(path)[1].lower() in DOC_EXT:
                if path in self.seen and key[0] not in TEST_SIZE and now - self.full.get(path, 0) < 86400:
                    self.light.add(path)  # documento che stai salvando di nuovo
                else:
                    self.full[path] = now
            self.seen[path] = key
            self.given[path] = now
            ready.append(path)
        for table in (self.seen, self.pending):
            for path in [p for p in table if p not in current and not os.path.lexists(p)]:
                del table[path]  # sparito: se ricompare lo ricontrollo
        return ready


def usb_disk(letter):
    """True se l'unita' e' un disco collegato via USB (Windows lo presenta come disco fisso)."""
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32")
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = k32.CreateFileW(f"\\\\.\\{letter}:", 0, 3, None, 3, 0, None)
        if handle in (None, wintypes.HANDLE(-1).value):
            return False
        try:
            query = (wintypes.DWORD * 3)(0, 0, 0)  # descrizione del dispositivo, richiesta normale
            out = ctypes.create_string_buffer(1024)
            size = wintypes.DWORD()
            ok = k32.DeviceIoControl(handle, 0x002D1400, query, ctypes.sizeof(query), out, len(out),
                                     ctypes.byref(size), None)
            return bool(ok) and int.from_bytes(out.raw[28:32], "little") == 7  # 7 = USB
        finally:
            k32.CloseHandle(handle)
    except Exception as e:
        debug(f"unita' {letter}: {e!r}")
        return False


def external_drives():
    """Chiavette, schede e dischi USB collegati e leggibili."""
    if os.name != "nt":
        return unix_drives()
    import ctypes
    k32 = ctypes.WinDLL("kernel32")
    k32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    k32.SetErrorMode(1)  # un lettore di schede vuoto non deve far comparire avvisi
    k32.QueryDosDeviceW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    device = ctypes.create_unicode_buffer(512)
    system = os.environ.get("SystemDrive", "C:")[:1].upper()
    mask = k32.GetLogicalDrives()
    found = set()
    for i in range(26):
        letter = chr(ord("A") + i)
        if not mask >> i & 1 or letter == system:
            continue
        root = letter + ":\\"
        kind = k32.GetDriveTypeW(root)  # 2 rimovibile, 3 fisso
        # solo volumi su un disco vero: i dischi virtuali (cloud) scaricherebbero tutto se scansionati
        if not k32.QueryDosDeviceW(letter + ":", device, 512) or "harddiskvolume" not in device.value.lower():
            continue
        if (kind == 2 or (kind == 3 and usb_disk(letter))) and os.path.isdir(root):
            found.add(root)
    return found


def idle_seconds():
    """Da quanto tempo non si usano tastiera e mouse."""
    if os.name != "nt":
        return unix_idle_seconds()
    try:
        import ctypes

        class LastInput(ctypes.Structure):
            _fields_ = [("size", ctypes.c_uint), ("tick", ctypes.c_uint)]
        info = LastInput(ctypes.sizeof(LastInput), 0)
        if not ctypes.WinDLL("user32").GetLastInputInfo(ctypes.byref(info)):
            return 0
        return ((ctypes.WinDLL("kernel32").GetTickCount() - info.tick) & 0xFFFFFFFF) / 1000
    except Exception:
        return 0


def fullscreen_busy():
    """True se c'e' un gioco, un video o una presentazione a schermo intero."""
    if os.name != "nt":
        return unix_fullscreen()
    try:
        import ctypes
        state = ctypes.c_int()
        if ctypes.WinDLL("shell32").SHQueryUserNotificationState(ctypes.byref(state)):
            return False
        return state.value in (2, 3, 4)
    except Exception:
        return False


def dialog_open(window):
    """True se sopra la finestra c'e' un riquadro di Windows in attesa di risposta (conferma, scelta di un file)."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        user32, hwnd = ctypes.windll.user32, ctypes.c_void_p(int(window.wm_frame(), 16))
        return bool(user32.IsWindow(hwnd)) and not user32.IsWindowEnabled(hwnd)
    except Exception:
        return False


# ----------------------------------------------------------------- cosa parte da solo con Windows
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
ONCE_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
WOW_KEY = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion"
OFF_KEY = r"Software\MioAntivirus\Disattivati"  # voci Utente disattivate (come nelle versioni precedenti)
DISABLED_FILE = APP_DIR / "avvio_disattivato.json"  # le altre voci disattivate, per poterle riattivare
DISABLED_DIR = APP_DIR / "avvio_disattivato"        # collegamenti tolti da "Esecuzione automatica"
KNOWN_STARTUP_FILE = APP_DIR / "avvio_noto.json"
OWN_ENTRY = "MioAntivirus"
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe", "conhost.exe", "curl.exe", "bitsadmin.exe", "certutil.exe"}
# file che contengono codice: in una riga di comando contano questi (non, per esempio, un file di impostazioni)
CODE_EXT = {".exe", ".dll", ".cpl", ".scr", ".com", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".bat",
            ".cmd", ".lnk", ".msi", ".jar", ".py", ".pyw"}
# "cancella questo file" o "questa cartella" e basta: lo fanno installazioni e aggiornamenti (per esempio OneDrive)
CLEANUP_RE = re.compile(r'''^"?(?:[^"]*\\)?cmd(?:\.exe)?"?(?:\s+/[a-z])*\s+/c\s+"?(?:del|erase|rmdir|rd)\b[^&|<>^]*$''', re.I)

TASKS_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$tutte = @(Get-ScheduledTask)
if ($tutte.Count -eq 0) { exit }  # elenco non riuscito: su Windows ce ne sono sempre
$tutte | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
    $a = @($_.Actions | Where-Object { $_.Execute })[0]
    if ($a) { "TASK`t$($_.TaskPath)$($_.TaskName)`t$($_.State)`t$($a.Execute)`t$($a.Arguments)" }
}
"FINE"
"""


def registry_item(root, sub, name, command, active=True):
    return dict(id=f"reg|{root}|{sub}|{name}", kind="reg", root=root, sub=sub, name=name, command=str(command),
                stamp=str(command), where="Utente" if root == "HKCU" else "Tutti", active=active)


def registry_hive(root):
    import winreg
    return winreg.HKEY_CURRENT_USER if root == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def registry_values(root, sub):
    """(nome, valore) di una chiave del registro; vuoto se la chiave non c'e' (o non e' Windows)."""
    out = []
    try:
        import winreg
        with winreg.OpenKey(registry_hive(root), sub) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                name, value, _ = winreg.EnumValue(k, i)
                out.append((name, value))
    except (ImportError, OSError):
        pass
    return out


def registry_autostart():
    places = (("HKCU", RUN_KEY), ("HKCU", ONCE_KEY), ("HKLM", RUN_KEY), ("HKLM", ONCE_KEY),
              ("HKLM", WOW_KEY + r"\Run"), ("HKLM", WOW_KEY + r"\RunOnce"))
    return [registry_item(root, sub, name, value) for root, sub in places for name, value in registry_values(root, sub)]


def startup_folders():
    """Le cartelle "Esecuzione automatica": (percorso, vale per tutti gli utenti)."""
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    progdata = os.environ.get("ProgramData") or r"C:\ProgramData"
    tail_ = Path("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    return [(Path(appdata) / tail_, False), (Path(progdata) / tail_, True)]


def folder_autostart():
    out = []
    for folder, everyone in startup_folders():
        try:
            files = [p for p in folder.iterdir() if p.is_file() and p.name.lower() != "desktop.ini"]
        except OSError:
            continue
        for p in files:
            try:
                size = p.stat().st_size
            except OSError:
                continue
            out.append(dict(id=f"dir|{p}", kind="dir", name=p.name, command=str(p), path=str(p), stamp=str(size),
                            where="Tutti" if everyone else "Utente", active=True))
    return out


def task_autostart():
    """Attivita' pianificate non di Windows; None se l'elenco non e' riuscito."""
    try:
        lines = run_ps(TASKS_PS, timeout=60).splitlines()
    except Exception as e:
        debug(f"attivita' pianificate: {e!r}")
        return None
    if "FINE" not in (line.strip() for line in lines):
        return None
    out = []
    for line in lines:
        parts = line.split("\t")
        if len(parts) >= 5 and parts[0] == "TASK":
            task, state, exe, args = parts[1], parts[2], parts[3], "\t".join(parts[4:])
            command = f"{exe} {args}".strip()
            out.append(dict(id=f"task|{task}", kind="task", name=task.lstrip("\\"), task=task, command=command,
                            stamp=command, where="Attività pianificata", active=state != "Disabled"))
    return out


def command_files(command):
    """Tutti i file esistenti nominati in una riga di comando: il programma, ma anche script e librerie
    passati a powershell, wscript, rundll32 e simili."""
    cmd = os.path.expandvars(str(command).strip())
    if os.name != "nt":
        return unix_command_files(cmd)
    program = exe_from_command(cmd)
    if program and not os.path.isfile(program):  # solo il nome ("powershell"): Windows lo cerca nel PATH
        program = shutil.which(program) or program
    found = [program]
    found += re.findall(r'"([^"]+)"', cmd)
    found += re.findall(r"'([^']+)'", cmd)
    found += re.findall(r"""(?<![\w"'])[A-Za-z]:\\[^"'\s,;]+""", cmd)  # percorsi senza spazi
    out = []
    for n, f in enumerate(f.strip() for f in found):
        if f and f not in out and os.path.isfile(f) and (n == 0 or os.path.splitext(f)[1].lower() in CODE_EXT):
            out.append(f)
    return out


# in un comando di un interprete, questi sono i segni di un comando nascosto o di qualcosa preso da internet
SHADY_RE = re.compile(r"\s-e(?:c|nc|ncodedcommand)?\s+\S{6}|https?://|ftp://|frombase64|downloadstring|downloadfile|"
                      r"invoke-expression|\biex\b|invoke-webrequest|\biwr\b|javascript:|vbscript:|[&|^]", re.I)


def is_script_host(path):
    if os.name != "nt":
        base = os.path.basename(str(path)).lower()
        return bool(UNIX_INTERPRETER_RE.fullmatch(base)) or base in ("curl", "wget", "nc", "env", "xdg-open")
    name = str(path).replace("/", "\\").rsplit("\\", 1)[-1].lower()
    return (name if name.endswith(".exe") else name + ".exe") in SCRIPT_HOSTS


def uses_script_host(command):
    """True se il comando passa da un interprete di Windows (dove si nasconde il vero programma)."""
    return is_script_host(exe_from_command(command))


def cleanup_only(command):
    """True se il comando cancella soltanto qualcosa."""
    return bool(CLEANUP_RE.match(os.path.expandvars(str(command).strip())))


def shortcut_target(path):
    """Comando a cui punta un collegamento; per gli altri file il percorso stesso."""
    if not str(path).lower().endswith(".lnk"):
        return f'"{path}"'
    try:
        lines = run_ps('$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:MIO_FILE); '
                       '$s.TargetPath; $s.Arguments', {"MIO_FILE": str(path)}, timeout=30).splitlines()
        target = lines[0].strip() if lines else ""
        if target:
            return f'"{target}" {lines[1].strip() if len(lines) > 1 else ""}'.strip()
    except Exception as e:
        debug(f"collegamento {path}: {e!r}")
    return f'"{path}"'


def autostart_command(item):
    return shortcut_target(item["path"]) if item["kind"] == "dir" else item["command"]


def disabled_load():
    try:
        return json.loads(DISABLED_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


_disabled_lock = threading.Lock()


def disabled_remember(item):
    with _disabled_lock:
        write_atomic(DISABLED_FILE, json.dumps([i for i in disabled_load() if i["id"] != item["id"]] + [item],
                                               indent=1))


def disabled_forget(item_id):
    with _disabled_lock:
        write_atomic(DISABLED_FILE, json.dumps([i for i in disabled_load() if i["id"] != item_id], indent=1))


def set_startup(name, enabled):
    """Disattiva o riattiva un programma all'avvio dell'utente (senza perdere il comando)."""
    import winreg
    hkcu = winreg.HKEY_CURRENT_USER
    src, dst = (OFF_KEY, RUN_KEY) if enabled else (RUN_KEY, OFF_KEY)
    with winreg.OpenKey(hkcu, src, 0, winreg.KEY_ALL_ACCESS) as s_:
        val, typ = winreg.QueryValueEx(s_, name)
        with winreg.CreateKey(hkcu, dst) as d:
            winreg.SetValueEx(d, name, 0, typ, val)
        winreg.DeleteValue(s_, name)


def ps_quote(text):
    return "'" + str(text).replace("'", "''") + "'"


def machine_registry_ps(sub, action):
    """Comando che modifica una chiave di HKEY_LOCAL_MACHINE (serve l'amministratore)."""
    return ("$k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')"
            f".OpenSubKey({ps_quote(sub)}, $true); $k.{action}; $k.Close()")


def task_command(task, switch):
    """Attiva o disattiva un'attivita' pianificata, chiedendo l'amministratore solo se serve."""
    out = run_ps(f"schtasks.exe /Change /TN $env:MIO_TASK /{switch} 2>&1 | Out-Null; $LASTEXITCODE",
                 {"MIO_TASK": task}).split()
    if not out or out[-1] != "0":
        run_admin(f"schtasks.exe /Change /TN {ps_quote(task)} /{switch}")
    tasks = task_autostart()
    state = next((t["active"] for t in tasks or [] if t["task"] == task), None)
    return state is (switch == "ENABLE")


def disable_startup(item):
    """Disattiva una voce di avvio, in modo che si possa riattivare. True se alla fine non parte piu'."""
    if item["kind"] in UNIX_KINDS:
        return unix_startup_switch(item, False)
    if item["kind"] == "reg":
        if item["root"] == "HKCU" and item["sub"] == RUN_KEY:
            set_startup(item["name"], False)
        else:
            import winreg
            hive = registry_hive(item["root"])
            with winreg.OpenKey(hive, item["sub"]) as k:
                value, kind = winreg.QueryValueEx(k, item["name"])
            disabled_remember(dict(item, value=value, value_type=kind))
            if item["root"] == "HKCU":
                with winreg.OpenKey(hive, item["sub"], 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, item["name"])
            else:
                run_admin(machine_registry_ps(item["sub"], f"DeleteValue({ps_quote(item['name'])})"))
        return item["name"] not in [n for n, _ in registry_values(item["root"], item["sub"])]
    if item["kind"] == "dir":
        source = Path(item["path"])
        DISABLED_DIR.mkdir(parents=True, exist_ok=True)
        target = DISABLED_DIR / f"{uuid.uuid4().hex[:8]}_{source.name}"
        disabled_remember(dict(item, moved=str(target)))
        if item["where"] == "Tutti":
            run_admin(f"Move-Item -LiteralPath {ps_quote(source)} -Destination {ps_quote(target)} -Force")
        else:
            shutil.move(str(source), str(target))
        return not source.exists()
    disabled_remember(item)
    return task_command(item["task"], "DISABLE")


def enable_startup(item):
    """Riattiva una voce disattivata da Mio Antivirus. True se riuscito."""
    if item["kind"] in UNIX_KINDS:
        return unix_startup_switch(item, True)
    saved = next((i for i in disabled_load() if i["id"] == item["id"]), item)
    if item["kind"] == "reg":
        if item["root"] == "HKCU" and item["sub"] == RUN_KEY:
            set_startup(item["name"], True)
        elif item["root"] == "HKCU":
            import winreg
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, item["sub"]) as k:
                winreg.SetValueEx(k, item["name"], 0, saved.get("value_type", winreg.REG_SZ),
                                  saved.get("value", item["command"]))
        else:
            kind = "ExpandString" if saved.get("value_type") == 2 else "String"
            run_admin(machine_registry_ps(item["sub"], f"SetValue({ps_quote(item['name'])}, "
                                          f"{ps_quote(saved.get('value', item['command']))}, '{kind}')"))
        done = item["name"] in [n for n, _ in registry_values(item["root"], item["sub"])]
    elif item["kind"] == "dir":
        source, target = Path(saved.get("moved", "")), Path(item["path"])
        if item["where"] == "Tutti":
            run_admin(f"Move-Item -LiteralPath {ps_quote(source)} -Destination {ps_quote(target)}")
        elif not target.exists():
            shutil.move(str(source), str(target))
        done = target.exists()
    else:
        done = task_command(item["task"], "ENABLE")
    if done:
        disabled_forget(item["id"])
    return done


def startup_list():
    """Per lo strumento "Programmi all'avvio": voci attive e disattivate."""
    if os.name != "nt":
        return unix_autostart()
    items = registry_autostart() + folder_autostart() + (task_autostart() or [])
    seen = {i["id"] for i in items}
    items += [registry_item("HKCU", RUN_KEY, n, v, active=False) for n, v in registry_values("HKCU", OFF_KEY)]
    items += [dict(i, active=False) for i in disabled_load() if i["id"] not in seen]
    return items


class StartupGuard:
    """Ricorda cosa parte da solo con Windows e restituisce solo le novita'."""

    def __init__(self, path=KNOWN_STARTUP_FILE):
        self.path = path
        self.lock = threading.Lock()
        try:
            self.known = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.known = {}

    def news(self, group, items):
        """Voci nuove o cambiate. La prima volta prende solo nota di quello che c'e'. "again" dice che
        quella voce, identica, c'era gia' stata (certi programmi la tolgono e la rimettono)."""
        items = [i for i in items if i["name"] != OWN_ENTRY]
        with self.lock:
            known = self.known.get(group)
            seen = self.known.setdefault("viste", {})
            current = {i["id"]: i["stamp"] for i in items}
            out = []
            if known is not None:
                out = [dict(i, changed=i["id"] in known, again=seen.get(i["id"]) == i["stamp"])
                       for i in items if known.get(i["id"]) != i["stamp"]]
            if known != current:
                self.known[group] = current
                seen.update(current)
                while len(seen) > 600:
                    del seen[next(iter(seen))]
                write_atomic(self.path, json.dumps(self.known, indent=1))
        return out

    def remember(self, group, item):
        """Voce riattivata da te: non e' una novita'."""
        with self.lock:
            if group in self.known:
                self.known[group][item["id"]] = item["stamp"]
                write_atomic(self.path, json.dumps(self.known, indent=1))


# ----------------------------------------------------------------- programmi appena partiti
VERIFIED_FILE = APP_DIR / "programmi_controllati.json"
PROGRAM_POLL = 3  # secondi tra un'occhiata e l'altra


class ProgramWatcher:
    """Nota i programmi che partono e restituisce quelli mai controllati (o cambiati)."""

    def __init__(self, path=VERIFIED_FILE):
        self.path = path
        try:
            self.verified = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.verified = {}  # percorso -> [dimensione, data del file, quando e' stato controllato]
        self.pids = {}
        self.waiting = set()  # in attesa del controllo
        self.lock = threading.Lock()
        own = [sys.executable, str(Path(sys.executable).with_name("pythonw.exe"))]
        own += [find_clam_tool(n) for n in ("clamd", "clamscan", "freshclam")]
        self.own = {self.key(p) for p in own if p}
        self.app_dir = self.key(APP_DIR) + os.sep

    @staticmethod
    def key(path):
        return os.path.normcase(os.path.realpath(path))

    def known(self, path, now):
        key = self.key(path)
        if key in self.own or key in self.waiting or key.startswith(self.app_dir) or is_protected(path):
            return True  # i programmi di Windows e quelli dell'antivirus non si toccano
        try:
            st = os.stat(path)
        except OSError:
            return True
        rec = self.verified.get(key)
        return (bool(rec) and rec[0] == st.st_size and rec[1] == st.st_mtime_ns
                and now - rec[2] < CleanCache.MAX_DAYS * 86400)

    def poll(self):
        """Programmi partiti dall'ultima volta che vanno controllati."""
        current = running_exes()
        new = [exe for pid, exe in current.items() if self.pids.get(pid) != exe]
        self.pids = current
        now, fresh = time.time(), []
        for exe in dict.fromkeys(new):
            if os.path.isfile(exe) and not self.known(exe, now):
                self.waiting.add(self.key(exe))
                fresh.append(exe)
        return fresh

    def verify(self, paths):
        """A posto: non si ricontrollano finche' restano identici."""
        if not paths:
            return
        with self.lock:
            now = time.time()
            for p in paths:
                key = self.key(p)
                self.waiting.discard(key)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                self.verified[key] = [st.st_size, st.st_mtime_ns, now]
            if len(self.verified) > 4000:
                newest = sorted(self.verified.items(), key=lambda kv: -kv[1][2])[:3000]
                self.verified = dict(newest)
            write_atomic(self.path, json.dumps(self.verified))

    def done(self, path):
        """Controllo concluso senza dare il via libera: al prossimo avvio si ricontrolla."""
        self.waiting.discard(self.key(path))


# ----------------------------------------------------------------- nuove estensioni del browser
KNOWN_EXT_FILE = APP_DIR / "estensioni_note.json"
EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def extension_folders():
    """(browser, codice dell'estensione) -> cartella."""
    out = {}
    for browser, root in browser_roots():
        for folder in sorted(root.glob("*/Extensions/*")):
            if EXT_ID_RE.match(folder.name) and folder.is_dir():
                out.setdefault((browser, folder.name), folder)
    return out


def extension_info(folder):
    """(nome, rischio, cosa puo' fare) dalla versione piu' recente; None se non c'e' ancora."""
    manifests = sorted(folder.glob("*/manifest.json"),
                       key=lambda p: [int(n) for n in re.findall(r"\d+", p.parent.name)], reverse=True)
    if not manifests:
        return None
    man = manifests[0]
    heavy = {"cookies", "history", "nativeMessaging", "debugger", "proxy", "webRequest", "management",
             "clipboardRead", "privacy"}
    try:
        m = json.loads(man.read_text(encoding="utf-8-sig"))
        perms = [str(x) for key in ("permissions", "host_permissions") for x in m.get(key, []) if isinstance(x, str)]
        for cs in m.get("content_scripts", []):
            perms += cs.get("matches", [])
        all_sites = any(x in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for x in perms)
        strong = sorted(heavy.intersection(perms))
        risk = "Alto" if all_sites and strong else "Medio" if all_sites or strong else "Basso"
        detail = ", ".join((["accede a tutti i siti"] if all_sites else []) + strong) or "permessi limitati"
        return extension_name(man.parent, m), risk, detail
    except Exception as e:
        debug(f"estensione {man}: {e}")
        return folder.name, "Medio", "non riesco a leggere che permessi chiede"


class ExtensionGuard:
    """Ricorda le estensioni installate e restituisce quelle mai viste prima."""

    def __init__(self, path=KNOWN_EXT_FILE):
        self.path = path
        try:
            self.known = set(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            self.known = None

    def news(self):
        current = {f"{browser}|{ext}": (browser, folder) for (browser, ext), folder in extension_folders().items()}
        out = []
        if self.known is None:
            self.known = set(current)
        else:
            fresh = [k for k in current if k not in self.known]
            if not fresh:
                return []
            for k in fresh:
                browser, folder = current[k]
                info = extension_info(folder)
                if info:  # altrimenti si sta ancora installando: al prossimo giro
                    self.known.add(k)
                    out.append((browser, *info))
            if not out:
                return out
        write_atomic(self.path, json.dumps(sorted(self.known)))
        return out


# ----------------------------------------------------------------- testo della scheda Info
INFO_SECTIONS = [
    ("Che cos'è", [
        "Mio Antivirus controlla file, cartelle e interi dischi alla ricerca di minacce, isola quelle confermate, "
        "offre alcuni strumenti per tenere in ordine la sicurezza del computer. Non "
        "richiede registrazioni né chiavi.",
        "Funziona su Windows 10 e 11 (anche a 32 bit), su Linux e sulle ultime due versioni di macOS (26 e 27).",
        "Lavora con tre motori: il primo confronta i file con le firme di virus noti, il secondo con regole che "
        "riconoscono le famiglie di virus da come sono costruiti, il terzo è un'intelligenza artificiale che "
        "giudica anche programmi mai visti. In più confronta ogni programma con gli elenchi di impronte delle "
        "minacce.",
    ]),
    ("Home", [
        "La schermata iniziale mostra lo stato del computer (protetto, aggiornamento necessario, file da "
        "controllare o protezione incompleta) e i pulsanti per le funzioni principali.",
        "Se Windows segnala un problema con l'antivirus in tempo reale (quello che blocca i file mentre li "
        "apri) la schermata lo dice in rosso: un clic apre Sicurezza di Windows.",
    ]),
    ("Scansione", [
        "- Rapida: controlla le zone più a rischio, cioè download, desktop, cartelle temporanee, programmi che "
        "si avviano da soli e programmi in esecuzione.",
        "- Completa: controlla sempre tutto il disco C:.",
        "- Di un percorso: scrivi o scegli in alto un disco, una cartella o un file e premi \"Scansiona questo "
        "percorso\".",
        "- Dal tasto destro su un file, una cartella o un disco: \"Scansiona con Mio Antivirus\" (in Windows 11 "
        "sotto \"Mostra altre opzioni\").",
        "- Segnala anche i programmi potenzialmente indesiderati e i file con doppia estensione ingannevole.",
        "- Terzo motore (intelligenza artificiale): guarda solo i programmi senza una firma valida, fuori dalle "
        "cartelle di Windows e dei programmi installati; le librerie solo se appena arrivate o in Download, "
        "Desktop e file temporanei. Non è una certezza e può sbagliare: quello che trova va in File sospetti, mai "
        "in quarantena da solo. Lavora tutto sul tuo computer, nessun file viene inviato.",
        "Più file vengono analizzati insieme e usando più metodi di controllo. Una barra mostra percentuale e "
        "tempo rimasto. Non viene esclusa nessuna cartella; si saltano solo i file che stanno nel cloud e non "
        "su questo computer (OneDrive \"disponibile online\"), per non scaricarli.",
        "Per non far controllare due volte la stessa cosa, l'installazione chiede alla protezione di Windows di "
        "non ricontrollare i file che il motore principale legge (vale solo per quel programma): quando li apri "
        "o li avvii tu, li controlla come sempre. La disinstallazione rimette tutto com'era. Se la protezione "
        "di Windows non è attiva non c'è niente da chiedere.",
        "Per andare veloce: i file di Windows e di Microsoft con firma valida vengono riconosciuti chiedendolo a "
        "Windows, senza farli passare dai motori (la firma garantisce che sono identici agli originali); il "
        "secondo motore guarda solo programmi, script e documenti senza una firma valida (sugli altri il suo "
        "allarme verrebbe scartato comunque); non si rianalizzano i file "
        "rimasti identici: se un file viene modificato o infettato torna a essere controllato, gli elenchi di "
        "minacce vengono riconfrontati ogni volta e ogni 30 giorni il motore rianalizza tutto. Foto, video, musica e file molto grandi non vengono analizzati.",
    ]),
    ("Controlli automatici", [
        "Sono sempre tutti attivi: non c'è niente da accendere.",
        "- Guardia documenti: mette dei file esca nascosti in Documenti e Immagini, dentro una cartella «!Mio "
        "Antivirus - non cancellare» (sul Desktop non mette file esca), e nota i documenti "
        "rinominati a raffica, come fanno i virus che cifrano i file. Quando succede mette in pausa i programmi "
        "senza firma digitale che stanno scrivendo e ti chiede se chiuderli o riattivarli. Non ferma i programmi di "
        "Windows, dello Store o installati in Programmi, e un solo file esca cancellato o salvato di nuovo non fa "
        "scattare l'allarme. Interviene dopo i primi file toccati, non prima: per impedirlo del tutto accendi anche "
        "Strumenti, Protezione cartelle.",
        "- Autodifesa: i programmi senza permessi di amministratore non possono chiudere né sospendere "
        "l'antivirus. Se si chiude lo stesso (da Gestione attività o per un errore), si riapre da solo dopo qualche "
        "secondo: per chiuderlo davvero usa Esci dall'icona. Un virus con i permessi di amministratore, o fatto "
        "apposta, può riuscire a spegnerlo.",
        "- Download e Desktop: programmi, script, archivi e documenti nuovi vengono controllati appena arrivano, "
        "con un avviso se qualcosa non va. Il controllo avviene dopo l'arrivo e non impedisce di aprire il file "
        "nel frattempo.",
        "- Programmi appena avviati: se parte un programma senza firma digitale riconosciuta e mai controllato "
        "prima, viene analizzato subito; se è una minaccia viene chiuso e messo in quarantena. Il controllo "
        "avviene pochi secondi dopo l'avvio, non prima. Con un gioco o un video a schermo intero l'analisi "
        "completa aspetta che tu abbia finito.",
        "- Avvio di Windows: se qualcosa si aggiunge ai programmi che partono da soli (registro, cartella "
        "Esecuzione automatica, attività pianificate) ricevi un avviso. Se non è firmato puoi disattivarlo con "
        "un pulsante, e riattivarlo quando vuoi da Strumenti, Programmi all'avvio.",
        "- Estensioni del browser: quando ne compare una nuova ti dice cosa può fare e, se non l'hai aggiunta "
        "tu, come rimuoverla.",
        "- Chiavette e dischi USB: quando ne colleghi uno, ti propone la scansione.",
        "- Scansione rapida settimanale: parte se da una settimana non ne fai una, quando non usi il computer da "
        "qualche minuto (dopo dieci giorni anche se lo stai usando), mai con un programma a schermo intero. Se "
        "la fermi, se ne riparla la settimana dopo.",
        "La prima volta le due guardie (avvio ed estensioni) prendono solo nota di quello che c'è già: avvisano "
        "per le novità. Per ricontrollare tutto ciò che c'è già usa la scansione rapida e gli Strumenti.",
        "I motori si caricano solo quando c'è qualcosa da controllare e poi si spengono. Ogni sei ore si "
        "cercano definizioni nuove e si installa solo ciò che è cambiato; se stai usando il computer aspetta "
        "una pausa, al massimo un giorno.",
    ]),
    ("Lingua", [
        "Il programma parla italiano, inglese, spagnolo, francese, tedesco, portoghese, polacco, russo, cinese "
        "e giapponese. La scegli durante l'installazione e la cambi quando vuoi da Strumenti, in alto a destra: "
        "il programma si riavvia in un attimo nella lingua scelta.",
        "Il registro e le segnalazioni restano in italiano, la lingua del creatore del programma.",
    ]),
    ("Quando lavora", [
        "Si avvia con Windows come icona vicino all'orologio; la finestra si apre solo se la apri tu.",
        "L'icona vicino all'orologio dice come va. Verde: è tutto a posto. Gialla: ci sono file sospetti da "
        "controllare o l'aggiornamento è in ritardo. Rossa: c'è un problema, per esempio il motore non funziona, "
        "una minaccia non è ancora isolata, la guardia documenti ha fermato un programma o le firme sono ferme da "
        "più di una settimana. Un clic apre la Home, che spiega cosa fare. Se l'icona non c'è, l'antivirus è "
        "spento.",
        "Ferma interrompe la scansione. Dopo un arresto, la scansione successiva può impiegare qualche decina di "
        "secondi a partire, perché il motore viene ricaricato.",
    ]),
    ("Quarantena e falsi allarmi", [
        "Una minaccia confermata viene spostata in quarantena: è isolata e non può essere avviata. Dalla "
        "finestra Quarantena puoi ripristinarla o eliminarla.",
        "Per non fare danni, alcune cose vengono solo segnalate in File sospetti, senza spostarle: i file di "
        "Windows o con firma digitale valida indicati come minaccia dalle firme ufficiali del motore, i "
        "programmi potenzialmente indesiderati, i nomi ingannevoli e le segnalazioni meno sicure su programmi "
        "già installati.",
        "Anche il secondo motore è prudente: mette in quarantena solo file non firmati in Download, Desktop o "
        "cartelle temporanee; sui programmi installati si limita a segnalare.",
        "Non vengono segnalati affatto i file firmati da Microsoft, quelli noti come legittimi e le semplici "
        "anomalie dei file.",
        "Se il file è in uso, il programma chiude il processo che lo usa e lo toglie dall'avvio automatico; se "
        "non basta, riprova al prossimo avvio. Controlla anche dentro gli archivi zip.",
        "Con \"Segna come sicuro\" (o ripristinando un file) non verrà più segnalato finché resta identico.",
        "Fa eccezione il file di prova degli antivirus (EICAR), che viene riconosciuto sempre. Se la protezione "
        "di Windows non lascia leggere un file perché ci ha trovato un virus, il programma lo scrive.",
        "Minacce verificate: quando il creatore del programma controlla un file segnalato e lo trova dannoso, "
        "ne aggiunge l'impronta a un elenco firmato che il programma scarica da solo. Da quel momento quel file "
        "viene riconosciuto e messo in quarantena, anche se prima era solo tra i File sospetti.",
        "Falsi allarmi verificati: quando il creatore del programma controlla un file e lo trova pulito, lo "
        "aggiunge a un elenco firmato che il programma scarica da solo. Da quel momento non viene più segnalato; "
        "se era in quarantena lo trovi indicato come falso allarme e puoi ripristinarlo.",
        "Il secondo motore installato dal programma è riconosciuto come sicuro, finché è identico all'originale.",
    ]),
    ("File sospetti", [
        "I file segnalati ma non spostati restano nell'elenco File sospetti finché non decidi: segnarli come "
        "sicuri, metterli in quarantena o eliminarli. Nella Cronologia, doppio clic su una riga per vedere i "
        "file di quella scansione.",
        "Con \"Controlla online\" si apre nel browser l'analisi del file su un sito pubblico: parte solo "
        "l'impronta, mai il file.",
    ]),
    ("Strumenti", [
        "- Controllo del PC: firewall, protezione di Windows, controllo account, aggiornamenti e file hosts.",
        "- Programmi all'avvio: tutto ciò che parte da solo (registro, cartella di avvio, attività pianificate "
        "non di Windows), quali voci sono firmate, con la possibilità di disattivarle e riattivarle.",
        "- Programmi in esecuzione: quali sono senza firma, con la possibilità di chiuderli o scansionarli.",
        "- Connessioni di rete: quali programmi stanno comunicando con internet e verso dove.",
        "- Estensioni del browser: cosa possono fare quelle installate.",
        "- Analizza un file: impronta, firma, esito dei controlli di un singolo file.",
        "- Pulizia: elimina i file temporanei vecchi di più di un giorno, dopo la tua conferma.",
        "- Protezione web: su richiesta usa un servizio pubblico di filtraggio che blocca i siti pericolosi noti.",
        "- Protezione cartelle: su richiesta attiva quella di Windows, che blocca le modifiche ai tuoi documenti "
        "da programmi sconosciuti. In quel caso anche la quarantena può non riuscire in quelle cartelle.",
    ]),
    ("Aggiornamenti e cronologia", [
        "La prima volta il programma scarica anche i componenti e il modello del terzo motore (circa 20 MB).",
        "Un solo aggiornamento, con una sola barra, porta sul computer tutte le definizioni, che arrivano da "
        "fonti pubbliche; quelle dei motori vengono provate prima di usarle. "
        "Quando lo apri, il programma si aggiorna se l'ultimo aggiornamento ha più di sei ore. Aprendo la "
        "scheda Aggiornamenti (o premendo Aggiorna) per prima cosa cerca una versione nuova del programma: se "
        "c'è, la installa, si riavvia e solo dopo aggiorna le definizioni. Se il server delle firme del motore "
        "mette in pausa i download, il programma lo dice, tiene quelle già scaricate e riprova più tardi da "
        "solo. In Cronologia, per ogni giorno, resta l'ultimo aggiornamento riuscito e l'eventuale ultimo non "
        "riuscito.",
        "Anche il programma si aggiorna da solo: appena lo apri, e ogni due ore mentre è acceso, cerca una "
        "versione nuova, accetta solo quelle firmate, la installa e si riavvia da solo. Se è in corso una "
        "scansione o un aggiornamento aspetta che finisca; se stai guardando i risultati di una scansione, "
        "aspetta che chiudi la finestra. Python e i motori si aggiornano invece rilanciando l'installazione.",
        "Nella Home c'è scritto quando è in corso una scansione o un aggiornamento: un clic porta alla sua scheda.",
        "I colori seguono il tema chiaro o scuro di Windows. Sui computer con poca memoria il motore si carica "
        "solo quando serve.",
        "La Cronologia conserva le scansioni fatte e le minacce trovate, e permette di salvare un rapporto.",
    ]),
    ("Registro e segnalazioni", [
        "Il programma annota in un registro avvii, aggiornamenti, scansioni, tempi, quarantena ed errori. Con "
        "\"Apri il registro\" lo leggi sul tuo computer.",
        "Se qualcosa non va premi \"Invia segnalazione\": scrivi cosa è successo, controlla il testo che partirà "
        "e premi Invia. Il messaggio, il registro e i dati del computer arrivano al creatore del programma, che "
        "li usa per correggerlo. "
        "Dopo l'invio compare il grazie e la finestra si chiude da sola dopo dieci secondi.",
        "Il nome utente di Windows viene cancellato dal testo, anche quando sta nel nome di una cartella o "
        "di un file; restano gli altri nomi di file e programmi.",
        "Rilevamenti segnalati in automatico: quando un file risulta sospetto o va in quarantena, o lo segni "
        "come sicuro, al creatore arriva una scheda con l'impronta del file, la dimensione, il nome (solo per "
        "programmi e librerie: degli altri file solo il tipo), il genere di cartella, il motore e il motivo, "
        "l'esito, la firma digitale e i nomi di prodotto e azienda scritti nel file. Il file non viene mai "
        "inviato, e nemmeno il percorso o il nome utente. Serve a correggere i falsi allarmi e a riconoscere "
        "nuove minacce.",
        "Segnalazione del giorno: una volta al giorno, qualche minuto dopo l'avvio, al creatore arriva da "
        "solo anche il registro, per scoprire errori e problemi. In questo invio automatico i nomi dei "
        "documenti e delle cartelle vengono nascosti (restano il genere di cartella, il tipo di file e i nomi "
        "di programmi e librerie).",
        "Dati del computer: con le segnalazioni arrivano il sistema, il processore, la memoria, la scheda video "
        "e l'elenco dei programmi installati con la versione. Niente nomi, numeri di serie o indirizzi.",
        "La prima volta un avviso nella Home lo spiega: finché non premi \"Accetto\" non parte niente; dopo, i "
        "due invii restano sempre attivi.",
    ]),
    ("Privacy", [
        "Gli aggiornamenti vengono solo scaricati. Per riconoscere i file legittimi, l'impronta (non il file) dei "
        "soli file sospetti o analizzati può essere controllata in rete. Nessun file viene inviato. Cronologia, "
        "quarantena e impostazioni restano sul computer. Il registro e i dati del computer escono se invii tu "
        "una segnalazione e, dopo che hai premuto \"Accetto\", una volta al giorno (senza i nomi dei "
        "documenti), insieme alle schede dei rilevamenti descritte in Registro e segnalazioni. Tutto passa da "
        "un servizio online.",
    ]),
    ("Limiti", [
        "- Non sostituisce la protezione di Windows, che va lasciata attiva: qui nessun file viene bloccato "
        "mentre lo apri. Un programma pericoloso viene chiuso dopo essere partito, non prima.",
        "- Il controllo dei programmi avviati guarda il programma, non gli script che vengono eseguiti tramite "
        "i programmi di Windows.",
        "- Nessun antivirus rileva tutte le minacce.",
        "- Riconosce soprattutto minacce già note: una nuova o modificata può sfuggire.",
        "- Possono esserci falsi allarmi: controlla sempre prima di eliminare un file.",
    ]),
]

# fuori da Windows: inizio del paragrafo -> testo che lo sostituisce (None: il paragrafo non c'e')
INFO_UNIX = {
    "Lavora con tre motori": (
        "Lavora con tre motori: il primo confronta i file con le firme di virus noti, il secondo con regole che "
        "riconoscono le famiglie di virus da come sono costruiti, il terzo è un'intelligenza artificiale che "
        "giudica anche programmi per Windows mai visti. In più confronta ogni programma con gli elenchi di impronte "
        "delle minacce."),
    "Se Windows segnala": None,
    "Completa:": "Completa: controlla sempre tutto il computer.",
    "Terzo motore": (
        "Terzo motore (intelligenza artificiale): guarda solo i programmi fatti per Windows (.exe, .dll), che "
        "possono arrivare con un download o una chiavetta. Non è una certezza e può sbagliare: quello che trova va "
        "in File sospetti, mai in quarantena da solo. Lavora tutto sul tuo computer, nessun file viene inviato."),
    "Più file vengono analizzati": (
        "Più file vengono analizzati insieme e usando più metodi di controllo. Una barra mostra percentuale e "
        "tempo rimasto. Non viene esclusa nessuna tua cartella: si saltano solo quelle virtuali del sistema e gli "
        "altri dischi collegati."),
    "Per non far controllare due volte": None,
    "Per andare veloce": (
        "Per andare veloce non si rianalizzano i file rimasti identici: se un file viene modificato o infettato torna "
        "a essere controllato, gli elenchi di minacce vengono riconfrontati ogni volta e ogni 30 giorni il motore "
        "rianalizza tutto. Foto, video, musica e file molto grandi non vengono analizzati."),
    "Autodifesa:": (
        "Autodifesa: se l'antivirus si chiude all'improvviso (un errore, o qualcuno che lo termina), si riapre da "
        "solo dopo qualche secondo. Per chiuderlo davvero usa Esci dal menu dell'icona o il tasto Esci in questa "
        "scheda. Un virus fatto apposta può riuscire a spegnerlo."),
    "Programmi appena avviati:": (
        "Programmi appena avviati: se parte un programma che non è del sistema né installato e non è mai stato "
        "controllato, viene analizzato subito; se è una minaccia viene chiuso e messo in quarantena. Il controllo "
        "avviene pochi secondi dopo l'avvio, non prima."),
    "Avvio di Windows:": (
        "Avvio del computer: se qualcosa si aggiunge ai programmi che partono da soli ricevi un avviso. Se non è "
        "del sistema né installato puoi disattivarlo con un pulsante, e riattivarlo quando vuoi da Strumenti, "
        "Programmi all'avvio."),
    "Scansione rapida settimanale:": (
        "Scansione rapida settimanale: parte se da una settimana non ne fai una, quando non usi il computer da "
        "qualche minuto (dopo dieci giorni anche se lo stai usando). Se la fermi, se ne riparla la settimana dopo."),
    "Si avvia con Windows": "Si avvia con il computer come piccola icona; la finestra si apre solo se la apri tu.",
    "L'icona vicino all'orologio": (
        "L'icona dice come va. Verde: è tutto a posto. Gialla: ci sono file sospetti da controllare o "
        "l'aggiornamento è in ritardo. Rossa: c'è un problema, per esempio il motore non funziona, una minaccia non "
        "è ancora isolata, la guardia documenti ha dato l'allarme o le firme sono ferme da più di una settimana."),
    "Per non fare danni": (
        "Per non fare danni, alcune cose vengono solo segnalate in File sospetti, senza spostarle: i file del "
        "sistema, i programmi potenzialmente indesiderati, i nomi ingannevoli e le segnalazioni meno sicure su "
        "programmi già installati."),
    "Anche il secondo motore": (
        "Anche il secondo motore è prudente: mette in quarantena solo file in Download, Desktop o cartelle "
        "temporanee; sui programmi installati si limita a segnalare."),
    "Non vengono segnalati affatto": (
        "Non vengono segnalati affatto i file noti come legittimi e le semplici anomalie dei file."),
    "Fa eccezione il file di prova": (
        "Fa eccezione il file di prova degli antivirus (EICAR), che viene riconosciuto sempre."),
    "Controllo del PC:": (
        "Controllo del PC: firewall, aggiornamenti o protezioni del sistema, cifratura del disco e file hosts."),
    "Programmi all'avvio:": (
        "Programmi all'avvio: tutto ciò che parte da solo, con la possibilità di disattivare e riattivare le voci."),
    "Programmi in esecuzione:": (
        "Programmi in esecuzione: in cima quelli che non sono del sistema, con la possibilità di chiuderli o "
        "scansionarli."),
    "Analizza un file:": "Analizza un file: impronta ed esito dei controlli di un singolo file.",
    "Protezione web:": None,
    "Protezione cartelle:": None,
    "Il programma parla italiano": (
        "Il programma parla italiano, inglese, spagnolo, francese, tedesco, portoghese, polacco, russo, cinese e "
        "giapponese. All'installazione prende quella del sistema e la cambi quando vuoi da Strumenti, in alto a "
        "destra: il programma si riavvia in un attimo nella lingua scelta."),
    "I colori seguono": (
        "I colori seguono il tema chiaro o scuro del sistema. Sui computer con poca memoria il motore si carica solo "
        "quando serve."),
    "Il nome utente di Windows": (
        "Il nome utente viene cancellato dal testo, anche quando sta nel nome di una cartella o di un file; restano "
        "gli altri nomi di file e programmi."),
    "Non sostituisce la protezione": (
        "Non blocca i file mentre li apri: un programma pericoloso viene chiuso dopo essere partito, non prima."),
    "Il controllo dei programmi avviati": (
        "Il controllo dei programmi avviati guarda il programma, non gli script eseguiti tramite altri programmi."),
}
INFO_LINUX = {
    "Dal tasto destro": (
        "Dal tasto destro su un file o una cartella: \"Script\", poi \"Scansiona con Mio Antivirus\" (in KDE la "
        "voce è direttamente nel menu)."),
    "Guardia documenti:": (
        "Guardia documenti: mette dei file esca nascosti in Documenti e Immagini, dentro una cartella «!Mio "
        "Antivirus - non cancellare», e nota i documenti rinominati a raffica, come fanno i virus che cifrano i file. "
        "Quando succede mette in pausa i programmi sconosciuti che stanno scrivendo e ti chiede se chiuderli o "
        "riattivarli. Non ferma i programmi del sistema o installati, e un solo file esca cancellato o salvato di "
        "nuovo non fa scattare l'allarme. Interviene dopo i primi file toccati, non prima."),
    "Un solo aggiornamento": (
        "Un solo aggiornamento, con una sola barra, porta sul computer tutte le definizioni, che arrivano da fonti "
        "pubbliche; quelle dei motori vengono provate prima di usarle. Quando lo apri, il programma si aggiorna se "
        "l'ultimo aggiornamento ha più di sei ore. Aprendo la scheda Aggiornamenti (o premendo Aggiorna) per prima "
        "cosa cerca una versione nuova del programma: se c'è, la installa, si riavvia e solo dopo aggiorna le "
        "definizioni. Le firme del motore principale le scarica il sistema, da solo. In Cronologia, per ogni giorno, "
        "resta l'ultimo aggiornamento riuscito e l'eventuale ultimo non riuscito."),
}
INFO_MAC = {
    "Dal tasto destro": None,
    "Guardia documenti:": (
        "Guardia documenti: mette dei file esca nascosti in Documenti e Immagini, dentro una cartella «!Mio "
        "Antivirus - non cancellare», e controlla se qualcosa li modifica, come fanno i virus che cifrano i file. "
        "Quando succede ti avvisa: su macOS, senza i permessi di amministratore, non può sapere quale programma sta "
        "scrivendo e quindi non lo ferma. In quel caso fai una scansione."),
}
INFO_32 = "Nei computer a 32 bit il secondo motore non c'è."


def info_sections():
    """Il testo della scheda Info: su Linux e macOS cambiano le parti che riguardano Windows."""
    changes = {} if os.name == "nt" else dict(INFO_UNIX, **(INFO_MAC if MAC else INFO_LINUX))
    out = []
    for title, paragraphs in INFO_SECTIONS:
        shown = []
        for paragraph in paragraphs:
            bullet = "- " if paragraph.startswith("- ") else ""
            text = paragraph[len(bullet):]
            key = next((k for k in changes if text.startswith(k)), None)
            if key is not None:
                if changes[key] is None:
                    continue
                text = changes[key]
            shown.append(bullet + text)
        out.append((title, shown))
    if IS_32:
        out[0][1].append(INFO_32)
    return out


# ----------------------------------------------------------------- autodifesa
# Chi non e' amministratore non puo' chiudere, sospendere o manomettere il programma (neanche da Gestione
# attivita'); se si chiude lo stesso (un errore, un trucco), un secondo processo lo riapre. Un virus con i
# permessi di amministratore, o scritto apposta contro questo programma, puo' riuscirci comunque.
SELF_ACCESS = ("D:(A;;0x1fffff;;;SY)(A;;0x1fffff;;;BA)"   # sistema e amministratori: tutto (serve al Setup)
               "(A;;0x101000;;;OW)(A;;0x101000;;;WD)")    # gli altri, e l'utente stesso: solo guardare e aspettare
GUARDIAN_ARG = "--guardiano"
GUARDIAN_WATCH = "--attendi"
GUARDIAN_MUTEX = "Local\\MioAntivirusGuardiano"   # c'e' finche' il guardiano e' al lavoro
GUARDIAN_BYE = b"esco\n"
GUARDIAN_WAIT = 5     # secondi: il Setup chiude programma e guardiano insieme, prima che questo lo riapra
GUARDIAN_MAX = 5      # riaperture in dieci minuti, al massimo
_own_access = None    # i permessi di prima, per poterli rimettere


def protect_process(on=True):
    """Chiude (on) o riapre le porte di questo processo agli altri programmi dell'utente. True se riuscito."""
    global _own_access
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes
        k32, adv = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        adv.GetKernelObjectSecurity.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                                ctypes.POINTER(wintypes.DWORD)]
        adv.SetKernelObjectSecurity.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        me, what = k32.GetCurrentProcess(), 4  # solo l'elenco dei permessi (DACL)
        if _own_access is None:
            need = wintypes.DWORD()
            adv.GetKernelObjectSecurity(me, what, None, 0, ctypes.byref(need))
            old = ctypes.create_string_buffer(need.value or 1)
            if not adv.GetKernelObjectSecurity(me, what, old, need.value, ctypes.byref(need)):
                raise ctypes.WinError(ctypes.get_last_error())
            _own_access = old
        if on:
            new = ctypes.c_void_p()
            if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(SELF_ACCESS, 1, ctypes.byref(new), None):
                raise ctypes.WinError(ctypes.get_last_error())
            done = adv.SetKernelObjectSecurity(me, what, new)
            k32.LocalFree(new)
        else:
            done = adv.SetKernelObjectSecurity(me, what, _own_access)
        if not done:
            raise ctypes.WinError(ctypes.get_last_error())
        return True
    except Exception as e:
        debug(f"[autodifesa] permessi del processo: {e!r}")
        return False


def shutting_down():
    """True se Windows si sta spegnendo o l'utente sta uscendo."""
    if os.name != "nt":
        return False
    import ctypes
    return bool(ctypes.windll.user32.GetSystemMetrics(0x2000))


def guardian_lock():
    """Linux e macOS: il file che il guardiano tiene bloccato finche' lavora. None se e' gia' bloccato."""
    import fcntl
    APP_DIR.mkdir(parents=True, exist_ok=True)
    handle = open(APP_DIR / "guardiano.lock", "a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def guardian_present():
    """True se un guardiano e' gia' al lavoro."""
    if os.name != "nt":
        handle = guardian_lock()
        if handle:
            handle.close()
        return handle is None
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenMutexW.restype = wintypes.HANDLE
    k32.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k32.OpenMutexW(0x100000, False, GUARDIAN_MUTEX)
    if handle:
        k32.CloseHandle(handle)
    return bool(handle)


def guardian_job(*args):
    """Processo di appoggio dell'autodifesa: aspetta che il programma si chiuda e, se non ha salutato, lo riapre."""
    protect_process()
    if GUARDIAN_WATCH not in args:
        # si stacca: non risulta figlio del programma, cosi' chiudere quello da Gestione attivita' non chiude anche lui
        try:
            subprocess.Popen(helper_command(GUARDIAN_ARG, GUARDIAN_WATCH), stdin=0, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=NO_WINDOW, start_new_session=os.name != "nt")
            return 0
        except OSError as e:
            debug(f"[autodifesa] {e!r}")  # resta di guardia questo
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.CreateMutexW(None, False, GUARDIAN_MUTEX)  # si libera quando il processo finisce
    else:
        held = guardian_lock()  # si libera quando il processo finisce
        if held is None:
            return 0
    said = b""
    try:
        while True:
            piece = os.read(0, 64)  # niente da leggere finche' il programma e' aperto
            if not piece:
                break
            said = (said + piece)[-64:]
    except OSError:
        return 1
    if GUARDIAN_BYE.strip() in said:
        return 0
    time.sleep(GUARDIAN_WAIT)
    if shutting_down():
        return 0
    now = time.time()
    recent = [t for t in os.environ.get("MIO_RIAPERTURE", "").split(",") if t.isdigit() and now - int(t) < 600]
    if len(recent) >= GUARDIAN_MAX:
        debug("[autodifesa] il programma si è chiuso troppe volte di seguito: non lo riapro")
        return 1
    os.environ["MIO_RIAPERTURE"] = ",".join(recent + [str(int(now))])  # la copia nuova la eredita
    debug("[autodifesa] il programma si è chiuso all'improvviso: lo riapro")
    try:
        start_again(["--tray", "--riaperto"])
    except OSError as e:
        debug(f"[autodifesa] non riuscito: {e!r}")
        return 1
    return 0


def autostart_present():
    """True se la voce che avvia il programma insieme al computer c'e' ancora."""
    if os.name != "nt":
        entry = (Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_LABEL}.plist" if MAC
                 else xdg_config() / "autostart" / DESKTOP_ENTRY)
        return entry.is_file()
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, OWN_ENTRY)
        return True
    except (OSError, ImportError):
        return False


# ----------------------------------------------------------------- guardia documenti
# Comportamento da ransomware: i "file esca", che nessun programma onesto ha motivo di toccare, e i documenti
# rinominati a raffica ("foto.jpg" che diventa "foto.jpg.bloccato"). Quando succede, i programmi sconosciuti che
# stanno scrivendo vengono messi in pausa (non chiusi) e decide chi usa il computer. Interviene dopo i primi
# file toccati, non prima: il blocco preventivo e' la "Protezione cartelle" di Windows.
DECOY_FILE = APP_DIR / "esche.json"    # le esche create: percorso -> impronta
DECOY_NAMES = (("!_documento", ".docx"), ("!_foto", ".jpg"))  # il "!" le mette in cima alle cartelle
DECOY_HOME = "!Mio Antivirus"  # le esche stanno in una cartella loro, nascosta, con questo inizio: mai sul Desktop
DECOY_FILE_NAME = re.compile(r"!_(documento|foto)_[0-9a-f]{4}\.(docx|jpg)", re.I)
GUARD_PATHS = set()    # le esche di adesso: il controllo dei file nuovi le salta
GUARD_POLL = 0.3       # secondi tra un'occhiata e l'altra alle esche
STORM_FILES = 12       # documenti rinominati in modo strano ...
STORM_SECONDS = 15     # ... in questo tempo
DECOY_WINDOW = 60      # due esche toccate entro questo tempo contano insieme
WRITE_WINDOW = 0.5     # secondi in cui si guarda chi sta scrivendo
PERSONAL_EXT = DOC_EXT | {".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".txt", ".csv", ".jpg", ".jpeg", ".png",
                          ".gif", ".bmp", ".tif", ".tiff", ".heic", ".webp", ".avif", ".jfif", ".svg", ".raw",
                          ".cr2", ".nef", ".dng", ".mp3", ".m4a", ".wav", ".flac", ".ogg", ".mp4", ".m4v", ".mov",
                          ".avi", ".mkv", ".webm", ".wmv", ".psd", ".ai", ".dwg", ".epub", ".md"}
# secondi nomi normali: copie di appoggio, scaricamenti a meta', descrizioni delle foto, archivi
SIDE_EXT = {".tmp", ".part", ".partial", ".crdownload", ".download", ".opdownload", ".bak", ".old", ".orig", ".json",
            ".xmp", ".xml", ".aae", ".thm", ".lnk", ".url", ".zip", ".7z", ".rar", ".gz", ".log", ".ini"}
# con questi non conta la firma: eseguono quello che gli si passa
INTERPRETERS = (SCRIPT_HOSTS - {"conhost.exe"}) | {"python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe",
                                                   "java.exe", "javaw.exe"}
DECOY_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDABQODxIPDRQSEBIXFRQYHjIhHhwcHj0sLiQySUBMS0dARkVQWnNiUFVtVkVGZIhlbXd7gYKBTmCN"
    "l4x9lnN+gXz/2wBDARUXFx4aHjshITt8U0ZTfHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHz/wAAR"
    "CAAIAAgDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEG"
    "E1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWG"
    "h4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEB"
    "AQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYk"
    "NOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0"
    "tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwCKiiiuowP/2Q==")


def guarded_folders():
    """Documenti, Immagini e Desktop, anche se Windows li ha spostati (per esempio in OneDrive)."""
    wanted = {"Personal": Path.home() / "Documents", "My Pictures": Path.home() / "Pictures",
              "Desktop": Path.home() / "Desktop"}
    if os.name != "nt":
        wanted = {"Personal": user_dir("DOCUMENTS", "Documents"), "My Pictures": user_dir("PICTURES", "Pictures"),
                  "Desktop": user_dir("DESKTOP", "Desktop")}
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                for value in list(wanted):
                    try:
                        wanted[value] = Path(os.path.expandvars(winreg.QueryValueEx(k, value)[0]))
                    except OSError:
                        pass
        except (ImportError, OSError) as e:
            debug(f"cartelle: {e!r}")
    folders = {}
    for d in wanted.values():
        if d.is_dir():
            folders.setdefault(os.path.normcase(os.path.abspath(d)), str(d))
    return list(folders.values())


def shell_folder(value, default):
    """Una cartella di Windows dell'utente (Desktop, menu Start), anche se e' stata spostata."""
    if os.name != "nt" and value == "Desktop":
        return user_dir("DESKTOP", "Desktop")
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                return Path(os.path.expandvars(winreg.QueryValueEx(k, value)[0]))
        except (ImportError, OSError) as e:
            debug(f"cartelle: {value}: {e!r}")
    return Path(default)


def desktop_folder():
    return shell_folder("Desktop", Path.home() / "Desktop")


def on_desktop(folder):
    """True se la cartella e' il Desktop o ci sta dentro."""
    desktop = os.path.normcase(os.path.abspath(desktop_folder()))
    path = os.path.normcase(os.path.abspath(folder))
    return path == desktop or path.startswith(desktop + os.sep)


def restore_desktop_link():
    """La 12.1 toglieva dal Desktop il collegamento per aprire il programma, che invece serve: lo rimette,
    copiandolo dal menu Start. False se non ci riesce (si riprova al prossimo avvio)."""
    link = desktop_folder() / "Mio Antivirus.lnk"
    menu = shell_folder("Programs", Path(os.environ.get("APPDATA") or Path.home())
                        / "Microsoft" / "Windows" / "Start Menu" / "Programs") / "Mio Antivirus.lnk"
    try:
        if not link.exists():
            link.write_bytes(menu.read_bytes())
            debug("[desktop] rimesso il collegamento per aprire Mio Antivirus")
        return True
    except OSError as e:
        debug(f"[desktop] collegamento non rimesso: {e}")
        return False


def folders_already_protected():
    """True se la Protezione cartelle di Windows e' accesa (se non si riesce a saperlo: False)."""
    if os.name != "nt":
        return False
    try:
        return folder_protection_on()
    except Exception as e:
        debug(f"[guardia documenti] Protezione cartelle non letta: {e!r}")
        return False


def decoy_bytes(ext):
    """Il contenuto di un'esca: un vero documento o una vera immagine, con scritto cos'e'."""
    note = tr("File esca di Mio Antivirus: non modificarlo e non spostarlo. Serve a scoprire i programmi che "
              "cifrano i documenti.")
    if ext == ".jpg":
        return DECOY_JPEG + note.encode("utf-8")
    if ext != ".docx":
        return note.encode("utf-8")
    text = note.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    package = "http://schemas.openxmlformats.org/package/2006/"
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    parts = {
        "[Content_Types].xml":
            f'{head}<Types xmlns="{package}content-types"><Default Extension="rels" ContentType="application/'
            'vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.'
            'wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels":
            f'{head}<Relationships xmlns="{package}relationships"><Relationship Id="rId1" Type="{office}" '
            'Target="word/document.xml"/></Relationships>',
        "word/document.xml":
            f'{head}<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
            f'<w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>'}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for name, body in parts.items():
            z.writestr(name, body)
    return buffer.getvalue()


def hide(path):
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2)  # nascosto
    elif MAC:
        try:
            os.chflags(path, stat.UF_HIDDEN)
        except (OSError, AttributeError) as e:
            debug(f"non nascosto: {e!r}")
    elif os.path.isdir(path):  # il gestore dei file non mostra i nomi scritti nel file ".hidden"
        hidden_names(os.path.dirname(path), add=os.path.basename(path))


def write_hidden(path, data):
    """Scrive un file nascosto. Windows rifiuta di ricreare da capo un file nascosto: lo si riscrive."""
    with open(path, "r+b" if os.path.exists(path) else "xb") as f:
        f.write(data)
        f.truncate()
    hide(path)


def decoy_home_name(decoys):
    """Il nome della cartella delle esche: quello gia' in uso, altrimenti nella lingua scelta."""
    for path in decoys:
        name = os.path.basename(os.path.dirname(path))
        if name.startswith(DECOY_HOME):
            return name
    return f"{DECOY_HOME} - {tr('non cancellare')}"


def put_decoy(path):
    """Scrive un'esca, creando la sua cartella (nascosta) se manca; ritorna l'impronta del contenuto."""
    home = os.path.dirname(path)
    if not os.path.isdir(home):
        os.mkdir(home)
        hide(home)
    data = decoy_bytes(os.path.splitext(path)[1])
    write_hidden(path, data)
    return hashlib.sha256(data).hexdigest()


def drop_decoy_home(folder):
    """Toglie la cartella delle esche, solo se e' rimasta vuota."""
    if os.path.basename(folder).startswith(DECOY_HOME):
        try:
            os.rmdir(folder)
        except OSError:
            return
        if os.name != "nt" and not MAC:
            hidden_names(os.path.dirname(folder), remove=os.path.basename(folder))


def is_decoy_file(path):
    """True se nome e contenuto sono proprio quelli di un'esca di Mio Antivirus, in qualunque lingua."""
    if not DECOY_FILE_NAME.fullmatch(os.path.basename(path)):
        return False
    try:
        if os.path.getsize(path) > 8192:
            return False
        with open(path, "rb") as f:
            data = f.read()
        if path.lower().endswith(".jpg"):
            return data.startswith(DECOY_JPEG) and b"Mio Antivirus" in data[len(DECOY_JPEG):]
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return (sorted(z.namelist()) == ["[Content_Types].xml", "_rels/.rels", "word/document.xml"]
                    and b"Mio Antivirus" in z.read("word/document.xml"))
    except (OSError, zipfile.BadZipFile, KeyError, RuntimeError, ValueError):
        return False


def clear_old_decoys(known, folders):
    """Toglie le esche che le versioni di prima lasciavano sul Desktop e sciolte in Documenti e Immagini.
    Si cancella solo un file che e' rimasto com'era: mai uno che qualcuno ha cambiato."""
    candidates = set(known)
    for folder in [*folders, str(desktop_folder())]:
        try:
            candidates.update(os.path.join(folder, n) for n in os.listdir(folder) if DECOY_FILE_NAME.fullmatch(n))
        except OSError:
            pass
    removed = set()
    for path in sorted(candidates):
        if os.path.basename(os.path.dirname(path)).startswith(DECOY_HOME) or not os.path.isfile(path):
            continue
        try:
            if is_decoy_file(path) or known.get(path) == hash_sha256(path):
                os.remove(path)
                removed.add(os.path.normcase(path))
        except OSError as e:
            debug(f"[guardia documenti] esca di prima non tolta: {path}: {e}")
    if removed:
        debug(f"[guardia documenti] tolte {len(removed)} esche dal Desktop e dalle cartelle principali")
    return len(removed)


def decoys_load(record=DECOY_FILE):
    try:
        return dict(json.loads(record.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return {}


def remove_decoys(record=DECOY_FILE):
    """Toglie le esche, solo quelle ancora intatte, e le loro cartelle se restano vuote."""
    for path, sha in decoys_load(record).items():
        try:
            if hash_sha256(path) == sha:
                os.remove(path)
        except OSError:
            pass
        drop_decoy_home(os.path.dirname(path))
    GUARD_PATHS.clear()
    try:
        record.unlink()
    except OSError:
        pass


def encrypted_from(old, new):
    """Se "new" sembra la versione cifrata di un documento o di una foto, il percorso di prima; altrimenti "".
    old e' il nome prima della rinomina ("" per un file appena comparso)."""
    base, last = os.path.splitext(new.lower())
    if not last or last in PERSONAL_EXT or last in SIDE_EXT:
        return ""
    folder, name = os.path.split(new)
    parts = name.split(".")
    for i in range(len(parts) - 1, 1, -1):  # foto.jpg.bloccato, foto.jpg.[codice].bloccato
        before = ".".join(parts[:i])
        if os.path.splitext(before.lower())[1] in PERSONAL_EXT:
            return os.path.join(folder, before)
    if old and os.path.splitext(old.lower())[1] in PERSONAL_EXT:
        return old  # foto.jpg -> foto.bloccato, o un nome a caso
    return ""


class DocumentWatch:
    """Tiene d'occhio le esche e le rinomine nelle cartelle dei documenti."""

    def __init__(self, folders, record=DECOY_FILE, listen=True, write=True):
        self.folders, self.record = folders, record
        self.write = write  # falso: Windows protegge gia' le cartelle e bloccherebbe anche le esche
        self.decoys = decoys_load(record)  # percorso -> impronta
        self.stats = {}
        self.renamed, self.gone = {}, {}  # percorso di prima di un nome strano -> quando; file spariti -> quando
        self.hits, self.taken = {}, set()  # esche toccate -> quando; esche rinominate con un nome strano
        self.known = set()  # file dal nome strano che c'erano gia' accanto alle esche
        self.lock = threading.Lock()
        self.stopped = False
        clear_old_decoys(self.decoys, folders)
        self.create()
        if listen and (os.name == "nt" or not MAC):  # su macOS restano i file esca
            for folder in folders:
                threading.Thread(target=self.listen if os.name == "nt" else self.listen_unix, args=(folder,),
                                 daemon=True).start()

    @staticmethod
    def stat(path):
        try:
            st = os.stat(path)
            return (st.st_size, st.st_mtime_ns)
        except OSError:
            return None

    def create(self):
        """Crea le esche che mancano o che sono cambiate; quelle intatte restano. Stanno in Documenti e Immagini,
        dentro una cartella loro; sul Desktop niente (li' guarda solo le rinomine)."""
        found = (re.search(r"_([0-9a-f]{4})\.\w+$", p) for p in self.decoys)
        token = next((m[1] for m in found if m), uuid.uuid4().hex[:4])  # nomi diversi su ogni computer
        home = decoy_home_name(self.decoys)
        wanted = {}
        for folder in self.folders:
            if on_desktop(folder):
                continue
            for stem, ext in DECOY_NAMES:
                path = os.path.join(folder, home, f"{stem}_{token}{ext}")
                GUARD_PATHS.add(os.path.normcase(path))
                sha = self.decoys.get(path)
                try:
                    if not (sha and os.path.isfile(path) and hash_sha256(path) == sha):
                        if not self.write:
                            continue
                        sha = put_decoy(path)
                    wanted[path] = sha
                except OSError as e:
                    debug(f"[guardia documenti] esca non creata: {path}: {e}")
        self.decoys = wanted
        self.stats = {p: self.stat(p) for p in wanted}
        self.known = {other for path in wanted for other in self.successors(path)}
        self.hits = {}
        try:
            write_atomic(self.record, json.dumps(wanted))
        except OSError as e:
            debug(f"[guardia documenti] elenco delle esche: {e}")

    @staticmethod
    def successors(path):
        """I file col nome di quell'esca e un'estensione da copia cifrata (foto.jpg.bloccato, foto.bloccato)."""
        folder, name = os.path.split(path)
        stem = os.path.splitext(name)[0].lower() + "."
        try:
            names = os.listdir(folder)
        except OSError:
            return set()
        return {os.path.join(folder, n) for n in names
                if n.lower().startswith(stem) and n.lower() != name.lower()
                and os.path.splitext(n.lower())[1] not in PERSONAL_EXT | SIDE_EXT}

    def damage(self, path, sha):
        """Cosa e' successo a un'esca: "" niente, "cifrata" (riscritta in modo irriconoscibile, o sostituita da
        una copia col nome strano), "salvata" (cambiata restando un documento o una foto) o "sparita"."""
        now = self.stat(path)
        if now is not None and now == self.stats.get(path):
            return ""
        if now is None:
            return "cifrata" if self.successors(path) - self.known else "sparita"
        try:
            with open(path, "rb") as f:
                data = f.read(1024 * 1024)
        except OSError:
            return ""  # la sta usando qualcuno: la riguardo tra un attimo
        if hashlib.sha256(data).hexdigest() == sha:
            self.stats[path] = now
            return ""
        start = b"\xff\xd8\xff" if path.lower().endswith(".jpg") else b"PK"
        return "salvata" if len(data) < 4 or data.startswith(start) else "cifrata"

    def restore(self, path):
        """Rimette al suo posto un'esca sparita; se non si puo' (la cartella non c'e' piu') smette di guardarla."""
        try:
            if not self.write:
                raise OSError("Protezione cartelle accesa")
            self.decoys[path] = put_decoy(path)
            self.stats[path] = self.stat(path)
            write_atomic(self.record, json.dumps(self.decoys))
        except OSError as e:
            debug(f"[guardia documenti] esca non rimessa: {path}: {e}")
            self.decoys.pop(path, None)

    def examine(self, now):
        """Guarda le esche e annota quelle toccate; True se una ha tutta l'aria di essere stata cifrata."""
        strong = False
        self.hits = {p: t for p, t in self.hits.items() if now - t <= DECOY_WINDOW}
        with self.lock:
            taken = set(self.taken)
        for path, sha in list(self.decoys.items()):
            kind = "cifrata" if os.path.normcase(path) in taken else self.damage(path, sha)
            if not kind:
                continue
            debug(f"[guardia documenti] esca {kind}: {path}")
            self.hits.setdefault(path, now)
            strong = strong or kind == "cifrata"
            if kind == "sparita":  # di nuovo al suo posto: se sparisce ancora me ne accorgo
                self.restore(path)
            else:
                self.stats[path] = self.stat(path)  # la riguardo se cambia ancora
        return strong

    def seen(self, old, new, now=None):
        """Un file rinominato (old -> new) o appena comparso (old vuoto)."""
        now = time.time() if now is None else now
        if old:
            self.removed(old, now)
        if (old and os.path.normcase(old) in GUARD_PATHS
                and os.path.splitext(new.lower())[1] not in PERSONAL_EXT | SIDE_EXT):
            with self.lock:
                self.taken.add(os.path.normcase(old))
        before = encrypted_from(old, new)
        if before and os.path.normcase(before) not in GUARD_PATHS:
            with self.lock:
                self.renamed[before] = now

    def removed(self, path, now=None):
        """Un file cancellato o che ha cambiato nome."""
        with self.lock:
            self.gone[path] = time.time() if now is None else now

    def renames(self, now, least=1):
        """Quanti documenti sono spariti da poco dietro un nome strano (0 se sono meno di "least")."""
        with self.lock:
            self.renamed = {p: t for p, t in self.renamed.items() if now - t <= STORM_SECONDS}
            self.gone = {p: t for p, t in self.gone.items() if now - t <= STORM_SECONDS}
            if len(self.renamed) < least:
                return 0
            # conta solo chi e' sparito davvero: un file che sta arrivando con un nome provvisorio non c'entra
            count = sum(p in self.gone and not os.path.exists(p) for p in self.renamed)
            return count if count >= least else 0

    def stormy(self, now=None):
        """True se in poco tempo tanti documenti sono spariti dietro un nome strano."""
        return bool(self.renames(time.time() if now is None else now, STORM_FILES))

    def check(self, now=None):
        """"" se va tutto bene, altrimenti cosa e' successo. Dopo un allarme chiamare create().
        Un'esca sola cancellata o salvata di nuovo non basta: puo' essere una pulizia, una sincronizzazione o
        una persona. Serve un'esca cifrata, oppure due toccate, oppure una insieme ad altri documenti rinominati."""
        now = time.time() if now is None else now
        strong = self.examine(now)
        folders = {os.path.dirname(p) for p in self.hits}
        if (strong or (len(self.hits) >= 2 and len(folders) >= min(2, len(self.folders)))
                or (self.hits and self.renames(now, 3))):
            reason = "un file esca è stato modificato"
        elif self.stormy(now):
            reason = "tanti documenti sono stati rinominati insieme"
        else:
            return ""
        with self.lock:
            self.renamed, self.gone, self.taken = {}, {}, set()
        self.hits = {}
        return reason

    def records(self, folder, data):
        """Legge le notifiche di Windows sui nomi dei file (FILE_NOTIFY_INFORMATION)."""
        old, off = "", 0
        while off + 12 <= len(data):
            following, action, size = struct.unpack_from("<III", data, off)
            name = os.path.join(folder, data[off + 12:off + 12 + size].decode("utf-16-le", errors="replace"))
            if action == 4:  # nome di prima di una rinomina
                old = name
            elif action == 5:  # nome nuovo
                self.seen(old, name)
                old = ""
            elif action == 1:  # file comparso
                self.seen("", name)
            elif action == 2:  # file cancellato
                self.removed(name)
            if not following:
                break
            off += following

    def listen(self, folder):
        """Su Windows: rinomine e file nuovi nella cartella e nelle sue sottocartelle."""
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateFileW.restype = wintypes.HANDLE
            k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            k32.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL,
                                                  wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                                  ctypes.c_void_p]
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = k32.CreateFileW(str(folder), 1, 7, None, 3, 0x02000000, None)
            if handle in (None, wintypes.HANDLE(-1).value):
                raise ctypes.WinError(ctypes.get_last_error())
            buf, got = ctypes.create_string_buffer(65536), wintypes.DWORD()
            while not self.stopped:
                if not k32.ReadDirectoryChangesW(handle, buf, len(buf), True, 0x1, ctypes.byref(got), None, None):
                    raise ctypes.WinError(ctypes.get_last_error())
                self.records(folder, buf.raw[:got.value])
            k32.CloseHandle(handle)
        except Exception as e:
            debug(f"[guardia documenti] {folder}: {e!r}")

    def listen_unix(self, folder):
        """Su Linux: rinomine e file nuovi nella cartella e nelle sue sottocartelle."""
        try:
            inotify_watch(self, folder)
        except Exception as e:
            debug(f"[guardia documenti] {folder}: {e!r}")

    def remove(self):
        self.stopped = True
        remove_decoys(self.record)


class WindowsProcesses:
    """I processi in esecuzione, quanto stanno scrivendo e i comandi per fermarli."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.ctypes = ctypes
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.nt = ctypes.WinDLL("ntdll")

        class Entry(ctypes.Structure):  # PROCESSENTRY32W
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("pid", wintypes.DWORD),
                        ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                        ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
                        ("exe", ctypes.c_wchar * 260)]

        class Counters(ctypes.Structure):  # IO_COUNTERS
            _fields_ = [(n, ctypes.c_ulonglong) for n in
                        ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]
        self.Entry, self.Counters = Entry, Counters
        k = self.k32
        k.OpenProcess.restype = k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k.Process32FirstW.argtypes = k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        k.GetProcessIoCounters.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters)]
        k.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        self.nt.NtSuspendProcess.argtypes = self.nt.NtResumeProcess.argtypes = [wintypes.HANDLE]

    def snapshot(self):
        """{pid: (pid del padre, percorso del programma)}; percorso vuoto se non si puo' sapere."""
        paths, out = running_exes(), {}
        shot = self.k32.CreateToolhelp32Snapshot(2, 0)
        entry = self.Entry()
        entry.dwSize = self.ctypes.sizeof(entry)
        more = self.k32.Process32FirstW(shot, self.ctypes.byref(entry))
        while more:
            out[entry.pid] = (entry.parent, paths.get(entry.pid, ""))
            more = self.k32.Process32NextW(shot, self.ctypes.byref(entry))
        self.k32.CloseHandle(shot)
        return out

    def _with(self, pid, access, call):
        handle = self.k32.OpenProcess(access, False, pid)
        if not handle:
            return None
        try:
            return call(handle)
        finally:
            self.k32.CloseHandle(handle)

    def counters(self, pid):
        """(scritture, byte scritti, altre operazioni sui file) dall'avvio del processo, oppure None."""
        c = self.Counters()
        if not self._with(pid, 0x1000, lambda h: self.k32.GetProcessIoCounters(h, self.ctypes.byref(c))):
            return None
        return (c.write_ops, c.write_bytes, c.other_ops)

    def suspend(self, pid):
        return bool(self._with(pid, 0x800, lambda h: self.nt.NtSuspendProcess(h) == 0))

    def resume(self, pid):
        return bool(self._with(pid, 0x800, lambda h: self.nt.NtResumeProcess(h) == 0))

    def kill(self, pid):
        return bool(self._with(pid, 0x1, lambda h: self.k32.TerminateProcess(h, 1)))


def family_of(procs, pid):
    """pid e tutti i processi che ha avviato (motore, appoggi, guardiano)."""
    family, grew = {pid}, True
    while grew:
        grew = False
        for child, (parent, _exe) in procs.items():
            if parent in family and child not in family:
                family.add(child)
                grew = True
    return family


def find_writers(tools, mine, skip, window=WRITE_WINDOW):
    """[(pid, percorso)] dei programmi che in questo momento stanno scrivendo, senza quelli di skip(percorso)."""
    before = {pid: tools.counters(pid) for pid in tools.snapshot()}
    time.sleep(window)
    procs = tools.snapshot()
    family, out = family_of(procs, mine), []
    for pid, (_parent, exe) in procs.items():
        if pid <= 4 or pid in family or not exe or skip(exe):
            continue
        now = tools.counters(pid)
        if now is None:
            continue
        old = before.get(pid) or (0, 0, 0)
        if now[0] - old[0] >= 2 or now[1] - old[1] >= 1024 or now[2] - old[2] >= 100:
            out.append((pid, exe))
    return out


def command_line(pid):
    """La riga di comando di un processo ("" se non si sa)."""
    if os.name != "nt":
        return unix_command_line(pid)
    try:
        return run_ps('(Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$env:MIO_PID)").CommandLine',
                      {"MIO_PID": str(pid)}, timeout=40).strip()
    except Exception as e:
        debug(f"riga di comando di {pid}: {e!r}")
        return ""


# ----------------------------------------------------------------- Linux e macOS
# Le stesse funzioni che su Windows passano dal registro, da PowerShell o dalle sue librerie. Dove il sistema
# non lo permette (senza permessi di amministratore) la funzione lo dice, invece di far finta.
def xdg_config():
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def user_dir(key, default):
    """Le cartelle dell'utente: su Linux possono avere il nome nella lingua del sistema (Scaricati, Scrivania)."""
    if os.name != "nt" and not MAC:
        found = re.search(rf'^XDG_{key}_DIR="(.+?)"', text_of(xdg_config() / "user-dirs.dirs"), re.M)
        if found:
            path = Path(found[1].replace("$HOME", str(Path.home())))
            if path != Path.home() and path.is_dir():
                return path
    return Path.home() / default


def open_path(path):
    """Apre un file o una cartella con il programma del sistema."""
    if os.name == "nt":
        os.startfile(path)
    else:
        subprocess.Popen(["open" if MAC else "xdg-open", str(path)], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def system_notify(text):
    """Avviso del sistema su Linux e macOS quando manca l'icona; False se non si puo'."""
    try:
        if MAC:
            script = f'display notification {json.dumps(text, ensure_ascii=False)} with title "Mio Antivirus"'
            args = ["osascript", "-e", script]
        elif shutil.which("notify-send"):
            args = ["notify-send", "-a", "Mio Antivirus", "Mio Antivirus", text]
        else:
            return False
        subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except OSError as e:
        debug(f"avviso di sistema: {e!r}")
        return False


def lower_priority(proc):
    """I motori lavorano senza rubare il posto ai programmi che stai usando."""
    if os.name != "nt":
        try:
            os.setpriority(os.PRIO_PROCESS, proc.pid, 10)
        except (OSError, AttributeError):
            pass


def keep_engine_log(stream):
    """Linux: il motore non puo' scrivere il suo registro nella cartella del programma, quindi lo raccolgo io."""
    log = APP_DIR / "motore.log"
    try:
        for line in stream:
            if log.exists() and log.stat().st_size > 1024 * 1024:
                os.replace(log, log.with_name("motore.vecchio.log"))
            with open(log, "ab") as f:
                f.write(line)
    except (OSError, ValueError):
        pass


# ---- firme del motore
def link_system_signatures():
    """Linux: collega le firme che il sistema tiene aggiornate nella cartella del motore. Ritorna la data della
    piu' nuova (0 se non ci sono)."""
    if os.name == "nt" or MAC or not SYSTEM_DB.is_dir():
        return 0
    ENGINE_DIR.mkdir(parents=True, exist_ok=True)
    files = {f.name: f for f in SYSTEM_DB.iterdir() if f.is_file() and f.suffix.lower() != ".dat"}
    for link in ENGINE_DIR.iterdir():
        if link.is_symlink() and os.readlink(link).startswith(f"{SYSTEM_DB}/") and link.name not in files:
            link.unlink()
    for name, original in files.items():
        if not os.path.lexists(ENGINE_DIR / name):
            (ENGINE_DIR / name).symlink_to(original)
    newest = 0
    for name, original in files.items():
        if os.path.splitext(name)[1].lower() in (".cvd", ".cld"):
            newest = max(newest, original.stat().st_mtime)
    return newest


def mac_fresh_conf():
    """macOS: il programma scarica le firme del motore nella sua cartella, con il suo file di configurazione."""
    ENGINE_DIR.mkdir(parents=True, exist_ok=True)
    conf = APP_DIR / "freshclam.conf"
    write_atomic(conf, f'DatabaseDirectory "{ENGINE_DIR}"\nDatabaseMirror database.clamav.net\n')
    return conf


# ---- comandi e programmi che partono da soli
def split_command(command):
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def looks_like_code(path):
    """Un programma o uno script, non un file di dati passato a un programma."""
    if os.path.splitext(path)[1].lower() in CODE_EXT | {".sh", ".pl", ".rb", ".command", ".scpt", ".appimage"}:
        return True
    if os.access(path, os.X_OK):
        return True
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return False


def unix_command_files(command):
    """Come command_files, per le righe di comando di Linux e macOS."""
    tokens = split_command(command)
    out = []
    for n, token in enumerate(tokens):
        path = (shutil.which(token) or token) if n == 0 else token
        if path not in out and os.path.isabs(path) and os.path.isfile(path) and (n == 0 or looks_like_code(path)):
            out.append(path)
    for token in tokens[1:]:  # i comandi dentro sh -c "..."
        for inner in re.findall(r"(?<![\w.=-])/[^\s\"';|&<>()]+", token):
            if inner not in out and os.path.isfile(inner) and looks_like_code(inner):
                out.append(inner)
    return out


def unix_command_line(pid):
    try:
        args = [a.decode("utf-8", "surrogateescape")
                for a in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0") if a]
        cwd = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        return output_of(["ps", "-o", "command=", "-p", str(pid)]).strip() if MAC else ""
    # uno script puo' essere indicato rispetto alla cartella da cui e' partito
    args = [os.path.join(cwd, a) if not os.path.isabs(a) and os.path.isfile(os.path.join(cwd, a)) else a
            for a in args]
    return " ".join(shlex.quote(a) for a in args)


def autostart_entry(kind, key, name, command, where, active, **extra):
    return dict(id=f"{kind}|{key}", kind=kind, name=name, command=command, stamp=command, where=where,
                active=active, **extra)


def desktop_entry(path):
    """La sezione principale di un file .desktop, come nome -> valore."""
    parts = text_of(path).split("[Desktop Entry]", 1)
    values = {}
    if len(parts) > 1:
        for line in parts[1].split("\n[", 1)[0].splitlines():
            key, sep, value = line.partition("=")
            if sep:
                values.setdefault(key.strip(), value.strip())
    return values


def mac_disabled():
    out = output_of(["launchctl", "print-disabled", f"gui/{os.getuid()}"], timeout=15)
    return {m[1] for m in re.finditer(r'"([^"]+)"\s*=>\s*(?:true|disabled)', out)}


def unix_autostart():
    """Quello che su Linux e macOS parte da solo con il computer."""
    items = []
    if MAC:
        import plistlib
        off = mac_disabled()
        for folder, where in ((Path.home() / "Library" / "LaunchAgents", "Utente"),
                              (Path("/Library/LaunchAgents"), "Tutti"), (Path("/Library/LaunchDaemons"), "Tutti")):
            for f in sorted(folder.glob("*.plist")):
                try:
                    info = plistlib.loads(f.read_bytes())
                    args = info.get("ProgramArguments") or [info.get("Program")]
                    command = " ".join(shlex.quote(str(a)) for a in args if a)
                    label = str(info.get("Label") or f.stem)
                except Exception:
                    continue
                name = OWN_ENTRY if label == LAUNCH_LABEL else label
                items.append(autostart_entry("plist", f, name, command, where,
                                             label not in off and not info.get("Disabled"), path=str(f), label=label))
    else:
        user, system = xdg_config() / "autostart", Path("/etc/xdg/autostart")
        names = sorted({f.name for folder in (user, system) for f in folder.glob("*.desktop")})
        for file_name in names:
            mine, common = user / file_name, system / file_name
            values = dict(desktop_entry(common), **desktop_entry(mine))  # la versione dell'utente ha la precedenza
            command = re.sub(r"\s*(?<!%)%[fFuUick]", "", values.get("Exec", "")).replace("%%", "%")
            if not command:
                continue
            active = (values.get("Hidden", "").lower() != "true"
                      and values.get("X-GNOME-Autostart-enabled", "").lower() != "false")
            name = OWN_ENTRY if file_name == DESKTOP_ENTRY else values.get("Name") or file_name
            items.append(autostart_entry("desktop", file_name, name, command, "Tutti" if common.is_file() else "Utente",
                                         active, path=str(mine if mine.is_file() else common), file=file_name))
        units = xdg_config() / "systemd" / "user"
        for f in sorted(units.glob("*.service")):
            found = re.search(r"^\s*ExecStart\s*=\s*[-@:+!]*(.+)$", text_of(f), re.M)
            if not found:
                continue
            state = output_of(["systemctl", "--user", "is-enabled", f.name], timeout=15).strip()
            items.append(autostart_entry("systemd", f.name, f.name, found[1].strip(), "Utente",
                                         state.startswith("enabled"), path=str(f)))
    for line in output_of(["crontab", "-l"], timeout=15).splitlines():
        text = line.strip()
        off_line = text.startswith(CRON_OFF)
        if off_line:
            text = text[len(CRON_OFF):].strip()
        if not text or text.startswith("#") or re.match(r"[A-Za-z_]\w*\s*=", text):
            continue
        fields = 1 if text.startswith("@") else 5
        parts = text.split(None, fields)
        if len(parts) <= fields:
            continue
        key = hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]
        items.append(autostart_entry("cron", key, parts[-1][:60], parts[-1], "Utente", not off_line, line=text))
    return items


def cron_switch(item, enabled):
    lines = output_of(["crontab", "-l"], timeout=15).splitlines()
    on, off = item["line"], CRON_OFF + item["line"]
    wanted, new = (off, on) if enabled else (on, off)
    if wanted not in [line.strip() for line in lines]:  # non si riscrive mai un elenco che non torna
        return False
    lines = [new if line.strip() == wanted else line for line in lines]
    r = subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=30)
    return r.returncode == 0


def unix_startup_switch(item, enabled):
    """Disattiva o riattiva una voce di avvio di Linux o macOS, in modo che si possa sempre rimettere."""
    if item["kind"] == "cron":
        return cron_switch(item, enabled)
    if item["kind"] in ("systemd", "plist"):
        if item["kind"] == "systemd":
            args = ["systemctl", "--user", "enable" if enabled else "disable", item["name"]]
        else:
            domain = "system" if item["path"].startswith("/Library/LaunchDaemons/") else f"gui/{os.getuid()}"
            args = ["launchctl", "enable" if enabled else "disable", f"{domain}/{item['label']}"]
        return subprocess.run(args, capture_output=True, timeout=30).returncode == 0
    user = xdg_config() / "autostart" / item["file"]
    text = user.read_text(encoding="utf-8", errors="replace") if user.is_file() else ""
    if enabled:
        if text:
            if set(desktop_entry(user)) <= {"Type", "Name", "Hidden"} and \
                    (Path("/etc/xdg/autostart") / item["file"]).is_file():
                user.unlink()  # era solo il blocco messo da noi a una voce di sistema
            else:
                write_atomic(user, re.sub(r"(?mi)^(Hidden\s*=\s*true|X-GNOME-Autostart-enabled\s*=\s*false)\n?", "",
                                          text))
        return True
    if text:
        text = re.sub(r"(?mi)^Hidden\s*=.*\n?", "", text).replace("[Desktop Entry]", "[Desktop Entry]\nHidden=true", 1)
    else:
        text = f"[Desktop Entry]\nType=Application\nName={item['name']}\nHidden=true\n"
    write_atomic(user, text)
    return True


# ---- avvio con il computer, menu delle applicazioni, tasto destro
def desktop_quote(text):
    """Un argomento della riga Exec di un file .desktop."""
    for char in ("\\", '"', "`", "$"):
        text = text.replace(char, "\\" + char)
    return '"' + text.replace("\\", "\\\\").replace("%", "%%") + '"'


def write_if_changed(path, data, mode=None):
    data = data.encode("utf-8") if isinstance(data, str) else data
    try:
        if path.read_bytes() == data:
            return
    except OSError:
        pass
    write_atomic(path, data)
    if mode:
        os.chmod(path, mode)


def register_unix():
    """Avvio con il computer, voce nel menu delle applicazioni e nel tasto destro (solo per l'utente)."""
    try:
        command = [python_exe(), str(BASE_FILE)]
        icon = APP_DIR / "icona.png"
        try:
            APP_DIR.mkdir(parents=True, exist_ok=True)
            tray_image("verde").resize((128, 128)).save(icon)
        except Exception as e:
            debug(f"icona: {e!r}")
        if MAC:
            import plistlib
            agent = Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_LABEL}.plist"
            write_if_changed(agent, plistlib.dumps(dict(Label=LAUNCH_LABEL, ProgramArguments=command + ["--tray"],
                                                        RunAtLoad=True, ProcessType="Interactive")))
            return
        quoted = " ".join(desktop_quote(a) for a in command)
        head = f"[Desktop Entry]\nType=Application\nName=Mio Antivirus\nIcon={icon}\nTerminal=false\n"
        write_if_changed(xdg_config() / "autostart" / DESKTOP_ENTRY,
                         head + f"Exec={quoted} --tray\nX-GNOME-Autostart-enabled=true\n")
        data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        write_if_changed(data / "applications" / DESKTOP_ENTRY,
                         head + f"Exec={quoted}\nCategories=Utility;Security;\nStartupWMClass=Mioantivirus\n")
        label, marker = tr("Scansiona con Mio Antivirus"), "# Mio Antivirus: voce del tasto destro"
        script = (f'#!/bin/sh\n{marker}\nfor f in "$@"; do\n  '
                  + " ".join(shlex.quote(a) for a in command) + ' --scan "$f" &\n  sleep 0.5\ndone\n')
        for folder in (data / "nautilus" / "scripts", data / "nemo" / "scripts"):
            folder.mkdir(parents=True, exist_ok=True)
            for old in folder.iterdir():  # dopo un cambio di lingua resta una sola voce
                if old.name != label and old.is_file() and marker in text_of(old)[:200]:
                    old.unlink()
            write_if_changed(folder / label, script, 0o755)
        menu = ("[Desktop Entry]\nType=Service\nMimeType=all/all;\nActions=scansione\nX-KDE-Priority=TopLevel\n\n"
                f"[Desktop Action scansione]\nName={label}\nIcon={icon}\nExec={quoted} --scan %f\n")
        write_if_changed(data / "kio" / "servicemenus" / DESKTOP_ENTRY, menu, 0o755)
    except Exception as e:
        debug(f"integrazione con il sistema: {e!r}")


def hidden_names(folder, add=None, remove=None):
    """Linux: i nomi scritti nel file ".hidden" di una cartella non compaiono nel gestore dei file."""
    listing = Path(folder) / ".hidden"
    names = [n for n in text_of(listing).splitlines() if n and n != remove]
    if add and add not in names:
        names.append(add)
    try:
        if names:
            write_atomic(listing, "\n".join(names) + "\n")
        else:
            listing.unlink(missing_ok=True)
    except OSError as e:
        debug(f"{listing}: {e}")


# ---- chiavette, uso del computer, schermo intero
def unix_drives():
    """Chiavette, dischi USB e immagini montate."""
    found = set()
    if MAC:
        for line in output_of(["mount"]).splitlines():
            m = re.match(r"/dev/\S+ on (/Volumes/.+?) \(", line)
            if m and os.path.isdir(m[1]):
                found.add(m[1])
        return found
    for line in text_of("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) > 2 and parts[0].startswith("/dev/") and parts[1].startswith(("/media/", "/run/media/", "/mnt/")):
            found.add(re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), parts[1]))
    return found


def unix_idle_seconds():
    if MAC:
        found = re.search(r'"HIDIdleTime"\s*=\s*(\d+)', output_of(["ioreg", "-c", "IOHIDSystem", "-d", "4"], timeout=10))
        return int(found[1]) / 1e9 if found else 10 ** 6
    found = re.search(r"uint64 (\d+)", output_of(
        ["dbus-send", "--session", "--print-reply", "--dest=org.gnome.Mutter.IdleMonitor",
         "/org/gnome/Mutter/IdleMonitor/Core", "org.gnome.Mutter.IdleMonitor.GetIdletime"], timeout=10))
    return int(found[1]) / 1000 if found else 10 ** 6  # dove non si sa, si considera libero


def unix_fullscreen():
    if MAC or not os.environ.get("DISPLAY") or not shutil.which("xprop"):
        return False
    active = re.search(r"window id # (0x[0-9a-f]+)", output_of(["xprop", "-root", "_NET_ACTIVE_WINDOW"], timeout=5))
    return bool(active) and int(active[1], 16) != 0 and \
        "_NET_WM_STATE_FULLSCREEN" in output_of(["xprop", "-id", active[1], "_NET_WM_STATE"], timeout=5)


def tray_visible():
    """Su GNOME l'icona in alto si vede solo se il sistema la sa mostrare."""
    if os.name == "nt" or MAC or "GNOME" not in os.environ.get("XDG_CURRENT_DESKTOP", "").upper():
        return True
    out = output_of(["dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                     "org.freedesktop.DBus.NameHasOwner", "string:org.kde.StatusNotifierWatcher"], timeout=5)
    return "boolean false" not in out


def tray_probe(*_args):
    """macOS: prova in un processo a parte che l'icona nella barra dei menu funzioni insieme alla finestra."""
    try:
        root = tk.Tk()
        root.withdraw()
        import AppKit
        import pystray
        icon = pystray.Icon("prova", tray_image("verde"), "prova", pystray.Menu(pystray.MenuItem("ok", None)),
                            darwin_nsapplication=AppKit.NSApplication.sharedApplication())
        icon.run_detached(setup=lambda i: None)
        icon.visible = True
        root.after(1500, root.destroy)
        root.mainloop()
        return 0
    except Exception as e:
        debug(f"prova dell'icona: {e!r}")
        return 1


# ---- strumenti
def unix_security_checks():
    out = []
    if MAC:
        text = output_of(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]).lower()
        if text:
            on = "enabled" in text and "disabled" not in text
            out.append(("Firewall", on, "attivo" if on else "disattivato"))
        for title, args, marker in (("Controllo delle applicazioni", ["spctl", "--status"], "assessments enabled"),
                                    ("Protezione dei file di sistema", ["csrutil", "status"], "enabled"),
                                    ("Cifratura del disco", ["fdesetup", "status"], "filevault is on")):
            text = output_of(args).lower()
            if text:
                on = marker in text and "disabled" not in text
                out.append((title, on, "attivo" if on else "disattivato"))
    else:
        ufw = re.search(r"^ENABLED=(\w+)", text_of("/etc/ufw/ufw.conf"), re.M)
        on = bool(ufw and ufw[1].lower() == "yes") or "active" in output_of(
            ["systemctl", "is-active", "firewalld"]).split()
        out.append(("Firewall", on, "attivo" if on else "disattivato"))
        periodic = text_of("/etc/apt/apt.conf.d/20auto-upgrades")
        if periodic or shutil.which("dnf"):
            timers = output_of(["systemctl", "is-enabled", "dnf-automatic.timer", "dnf5-automatic.timer"]).split()
            on = bool(re.search(r'Unattended-Upgrade\s+"[1-9]', periodic)) or "enabled" in timers
            out.append(("Aggiornamenti automatici", on, "attivi" if on else "disattivati"))
        disks = output_of(["lsblk", "-rno", "TYPE"]).split()
        if disks:
            out.append(("Cifratura del disco", "crypt" in disks, "attiva" if "crypt" in disks else "non attiva"))
    local = {"localhost", "localhost.localdomain", "localhost4", "localhost4.localdomain4", "localhost6",
             "localhost6.localdomain6", "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
             "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "broadcasthost", platform.node().lower(),
             platform.node().split(".")[0].lower()}
    added = [line for line in (l.split("#")[0].split() for l in text_of("/etc/hosts").splitlines())
             if len(line) > 1 and any(name.lower() not in local for name in line[1:])]
    out.append(("File hosts", not added,
                "non modificato" if not added else f"{len(added)} righe aggiunte: controlla"))
    return out


def unix_connections():
    rows, paths = [], running_exes()
    if MAC:
        pid, name = 0, ""
        for line in output_of(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn"]).splitlines():
            if line.startswith("p"):
                pid = int(line[1:] or 0)
            elif line.startswith("c"):
                name = line[1:]
            elif line.startswith("n") and "->" in line:
                rows.append((pid, name, line.split("->", 1)[1]))
    else:
        for line in output_of(["ss", "-tnpH", "state", "established"]).splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            who = re.search(r'\(\("([^"]*)",pid=(\d+)', line)
            rows.append((int(who[2]) if who else 0, who[1] if who else "?", parts[3]))
    out, seen = [], set()
    for pid, name, peer in rows:
        address = peer.rsplit(":", 1)[0].strip("[]")
        if address in ("127.0.0.1", "::1", "::ffff:127.0.0.1") or (pid, address) in seen:
            continue
        seen.add((pid, address))
        out.append((pid, f"{name}  \u2192  {peer}", paths.get(pid, "")))
    return out


# ---- guardia documenti
def inotify_watch(watch, folder, limit=4000):
    """Linux: rinomine e file nuovi nella cartella e nelle sue sottocartelle (inotify)."""
    import ctypes
    import select
    libc = ctypes.CDLL(None, use_errno=True)
    moved_from, moved_to, created, deleted = 0x40, 0x80, 0x100, 0x200
    is_dir, ignored = 0x40000000, 0x8000
    fd = libc.inotify_init1(0o2000000)  # chiuso per i processi avviati
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify non disponibile")
    folders, moved = {}, {}

    def add(path, new=False):
        for root, _subdirs, names in os.walk(path):
            if len(folders) >= limit:
                return
            wd = libc.inotify_add_watch(fd, os.fsencode(root), moved_from | moved_to | created | deleted)
            if wd >= 0:
                folders[wd] = root
            if new:  # una cartella appena comparsa: i file gia' dentro vanno guardati
                for name in names:
                    watch.seen("", os.path.join(root, name))
    try:
        add(folder)
        while not watch.stopped:
            if not select.select([fd], [], [], 1.0)[0]:
                for old in moved.values():  # spostati fuori dalle cartelle guardate
                    watch.removed(old)
                moved.clear()
                continue
            data, off = os.read(fd, 65536), 0
            while off + 16 <= len(data):
                wd, mask, cookie, size = struct.unpack_from("iIII", data, off)
                name = os.fsdecode(data[off + 16:off + 16 + size].rstrip(b"\0"))
                off += 16 + size
                if mask & ignored:
                    folders.pop(wd, None)
                    continue
                root = folders.get(wd)
                if root is None or not name:
                    continue
                path = os.path.join(root, name)
                if mask & is_dir:
                    if mask & (created | moved_to):
                        add(path, new=True)
                elif mask & moved_from:
                    moved[cookie] = path
                elif mask & moved_to:
                    watch.seen(moved.pop(cookie, ""), path)
                elif mask & created:
                    watch.seen("", path)
                elif mask & deleted:
                    watch.removed(path)
    finally:
        os.close(fd)


def is_interpreter(name):
    return name in INTERPRETERS or (os.name != "nt" and bool(UNIX_INTERPRETER_RE.fullmatch(name)))


class LinuxProcesses:
    """Come WindowsProcesses, leggendo /proc."""

    def snapshot(self):
        paths, out = running_exes(), {}
        for p in Path("/proc").glob("[0-9]*"):
            try:
                parent = int((p / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                continue
            out[int(p.name)] = (parent, paths.get(int(p.name), ""))
        return out

    def counters(self, pid):
        """Solo i byte scritti davvero sul disco: le scritture sullo schermo o in rete non contano."""
        try:
            values = dict(line.split(": ", 1) for line in Path(f"/proc/{pid}/io").read_text().splitlines())
            return (0, int(values["write_bytes"]), 0)
        except (OSError, ValueError, KeyError):
            return None

    @staticmethod
    def _send(pid, what):
        try:
            os.kill(pid, what)
            return True
        except OSError:
            return False

    def suspend(self, pid):
        return self._send(pid, signal.SIGSTOP)

    def resume(self, pid):
        return self._send(pid, signal.SIGCONT)

    def kill(self, pid):
        return self._send(pid, signal.SIGKILL)


class NoProcesses:
    """macOS: senza i permessi di amministratore non si sa chi sta scrivendo, la guardia avvisa soltanto."""

    def snapshot(self):
        return {}

    def counters(self, pid):
        return None

    def suspend(self, pid):
        return False

    def resume(self, pid):
        return False

    def kill(self, pid):
        return False


def trusted_program(path):
    """Fuori da Windows non ci sono firme digitali: di fiducia sono i programmi del sistema e quelli installati."""
    return bool(path) and (is_protected(path) or installed_software(path))


def trusted_row(signed, path):
    """Ordine nelle tabelle degli strumenti: in cima quello che va controllato."""
    return signed is True if os.name == "nt" else trusted_program(path)


def drive_label(root):
    return root[:2] if os.name == "nt" else os.path.basename(root.rstrip("/")) or root


def integrate_job(*_args):
    """Linux e macOS: l'installazione crea subito avvio automatico, voce nel menu e tasto destro."""
    if os.name != "nt":
        had_config = CONFIG_FILE.exists()
        set_language(choose_language(load_config(), had_config))
        register_unix()
    return 0


# ----------------------------------------------------------------- GUI
class App(tk.Tk):
    def __init__(self, server=None, start_hidden=False, scan_target=None, open_tools=False, reopened=False):
        super().__init__(**({} if os.name == "nt" or MAC else {"className": "mioantivirus"}))
        if start_hidden:
            self.withdraw()  # subito, cosi' la finestra non compare mai
        self.title("Mio Antivirus")
        try:
            if os.name == "nt":
                self.iconbitmap(default=str(BASE_FILE.with_name("icon.ico")))
            else:
                APP_DIR.mkdir(parents=True, exist_ok=True)
                picture = APP_DIR / "icona.png"
                tray_image("verde").resize((128, 128)).save(picture)
                self._icon_photo = tk.PhotoImage(file=str(picture))
                self.iconphoto(True, self._icon_photo)
        except Exception:
            pass
        if MAC:  # il clic sull'icona nel Dock riapre la finestra; "Esci" dal menu chiude davvero
            self.createcommand("::tk::mac::ReopenApplication", self.show_window)
            self.createcommand("::tk::mac::Quit", self.quit_app)
        self.geometry("1040x760")
        had_config = CONFIG_FILE.exists()
        self.cfg = load_config()
        set_language(choose_language(self.cfg, had_config))
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.worker = None
        self.worker_kind = ""  # "scansione" o "aggiornamento"
        self.server = server
        self.restart_to = None  # versione pronta per cui riavviarsi
        self._checking, self._checked_at = False, 0.0
        self._offline_tries = 0
        self.quitting = False  # chiusura voluta in corso
        self.guardian, self.guardian_starts = None, []  # il secondo processo dell'autodifesa
        self.proc_tools, self.guard_win = None, None
        self.guard_held, self.guard_allowed, self.guard_warned = {}, set(), 0.0  # pid in pausa / lasciati andare
        # aggiornamento chiesto (1: aperta la scheda, 2: tasto Aggiorna); da riprendere dopo il riavvio
        self._update_wanted = self._resume_update = 0
        self._ran_scan = self._arrival_busy = self.just_updated = False
        self.clam_proc = None
        self.indeterminate = False
        self.scan_indet = False
        self._sbar_t = 0.0
        # tutti i controlli sono sempre attivi: nessuna scelta per l'utente
        self.use_clam = self.use_bazaar = self.auto_quar = _On()
        self.scan_kind = "Completa"
        self.hidden = start_hidden
        self.light = total_ram_gb() < 6  # poca memoria: il motore non resta caricato
        self._threats = []
        self.targets = []
        self.tray = None
        self.tray_shown = ("verde", "")  # colore e scritta dell'icona vicino all'orologio
        self.home_action = ""  # cosa apre un clic sulla scritta in alto nella Home
        self.launched = time.time()
        self.engine = Engine()
        self.index = None
        self.busy = threading.Lock()  # scansione e protezione non lavorano insieme
        self._lock = threading.Lock()
        self._found = self._quar = self._ignored = 0
        self._approved = set()
        self._pending, self._reported = [], set()
        self.stop_event_watch = threading.Event()
        self.arrivals = queue.Queue()  # file nuovi da controllare in automatico
        self.auto_engine = Engine()  # motore separato, acceso solo quando serve
        self.auto_engine.conf_name, self.auto_engine.use_log = "motore_auto.conf", False
        self.usb_waiting = set()
        self.last_auto = ""
        self.programs, self.guard, self.extensions = ProgramWatcher(), StartupGuard(), ExtensionGuard()
        self.firme, self.second, self.third = Firme(), SecondEngine(), ThirdEngine()
        self.recheck = {}  # percorso -> (fonte, dettaglio) di cio' che una scansione fermata aveva gia' trovato
        self.hashed = set()  # programmi gia' confrontati con gli elenchi, in attesa che finisca lo schermo intero
        self.popups = []  # avvisi aperti in basso a destra
        self.result_rows = {}  # righe dei risultati com'erano prima di tradurle
        self._sending, self._sent_at = False, 0.0  # "Invia segnalazione"
        # rilevamenti in automatico: un invio alla volta, l'attesa dopo un errore, quando e' comparso l'avviso
        self._reporting, self._report_wait = False, 0.0
        self.fresh_proc = None
        self.setup_style()
        self.build_ui()
        self.build_tools()
        self.build_history()
        self.build_info()
        self.build_home()
        self.nb.bind("<<NotebookTabChanged>>", self.on_tab)
        self.report_callback_exception = lambda kind, value, tb: debug(
            "ERRORE NELLA FINESTRA: " + "".join(traceback.format_exception(kind, value, tb)))
        debug(f"--- AVVIO ({'solo icona' if start_hidden else 'finestra'}) --- " + system_summary())
        debug(f"[lingua] {LANG}")
        self.after(100, self.poll_queue)
        self.refresh_status()
        self.refresh_quar_count()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        # carico il motore subito, in sottofondo: quando premi scansione e' gia' pronto
        self.check_program()  # per prima cosa: c'e' una versione nuova del programma?
        threading.Thread(target=self.startup_tasks, daemon=True).start()
        if not start_hidden:  # avviato con Windows non fa nulla finche' non lo apri
            self.after(2500, self.after_program_check, self.auto_update, 0, 60000)
            self.after(500, self.after_program_check, self.preload_engine)
        else:
            self.after(180000, self.check_program)  # all'accensione la rete puo' non essere ancora pronta
        note = restart_note()
        self.just_updated = note.get("versione") == APP_VERSION and not note.get("avvisato")
        if self.just_updated:
            try:
                write_atomic(RESTART_FILE, json.dumps(dict(note, avvisato=True)))
            except OSError as e:
                debug(f"appunto del riavvio: {e}")
            self.after(1500, self.announce_update)
            if not start_hidden and note.get("davanti"):
                self.after(300, self.bring_to_front)
            if note.get("aggiorna") in (1, 2):  # gli aggiornamenti li avevi chiesti prima del riavvio
                self.after(900, self.resume_update, note["aggiorna"])
        threading.Thread(target=register_windows, daemon=True).start()
        self.tray = make_tray(self.q)
        if server:
            threading.Thread(target=self.serve, args=(server,), daemon=True).start()
        if start_hidden and not self.tray and not MAC:  # su macOS c'e' comunque l'icona nel Dock
            self.iconify()  # senza l'icona vicino all'orologio resta nella barra delle applicazioni
        if scan_target:
            self.q.put(("cmd", "scan", scan_target))
        if open_tools:  # riavvio per il cambio lingua: torno dov'eri
            self.nb.select(self.tools_tab)
            self.after(300, self.bring_to_front)
        self.after(100, self.refresh_home)
        threading.Thread(target=self.auto_loop, daemon=True).start()
        threading.Thread(target=self.arrival_worker, daemon=True).start()
        threading.Thread(target=self.program_loop, daemon=True).start()
        threading.Thread(target=self.guard_loop, daemon=True).start()
        threading.Thread(target=self.document_loop, daemon=True).start()
        self.after(60000, self.auto_tick)
        self.after(200, self.defense_apply)
        self.after(5000, self.guardian_tick)
        if reopened:
            self.after(4000, self.notify, "Il programma si era chiuso all'improvviso: l'ho riaperto.")

    # ---- aspetto, schermata iniziale, cronologia
    def setup_style(self):
        dark = windows_dark_mode()
        bg, panel, tab, fg, accent = (("#111827", "#1f2937", "#374151", "#e5e7eb", "#60a5fa") if dark else
                                      ("#f4f6fb", "#ffffff", "#e3e8f4", "#111111", "#2563eb"))
        self.option_add("*Text.background", panel)
        self.option_add("*Text.foreground", fg)
        self.option_add("*Text.insertBackground", fg)
        self.configure(bg=bg)
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", background=bg, foreground=fg, fieldbackground=panel, font=(UI_FONT, 10))
        st.configure("TNotebook", background=bg, borderwidth=0)
        st.configure("TNotebook.Tab", padding=(20, 9), background=tab, foreground=fg)
        st.map("TNotebook.Tab", background=[("selected", panel)], foreground=[("selected", accent)])
        st.map("TNotebook.Tab", padding=[("selected", (20, 9))], expand=[("selected", (0, 0, 0, 0))])
        st.configure("TButton", padding=(12, 6), background=panel, bordercolor=tab)
        st.map("TButton", background=[("active", tab)])
        st.configure("Treeview", rowheight=24, fieldbackground=panel, background=panel, foreground=fg)
        st.configure("Treeview.Heading", font=(UI_FONT, 10, "bold"))
        st.configure("Horizontal.TProgressbar", background=accent, troughcolor=tab, thickness=18)
        st.configure("TCombobox", fieldbackground=panel, background=tab, foreground=fg, arrowcolor=fg,
                     padding=(6, 4))
        st.map("TCombobox", fieldbackground=[("readonly", panel)], foreground=[("readonly", fg)],
               selectbackground=[("readonly", panel)], selectforeground=[("readonly", fg)])
        self.option_add("*TCombobox*Listbox.background", panel)
        self.option_add("*TCombobox*Listbox.foreground", fg)

    def big_button(self, parent, text, command, row, col, color="#2563eb"):
        if MAC:  # i tasti di macOS ignorano il colore di sfondo
            b = tk.Label(parent, text=tr(text), font=(UI_FONT, 13, "bold"), bg=color, fg="white", cursor="pointinghand",
                         width=20, height=2)
            b.bind("<Button-1>", lambda _e: command())
        else:
            b = tk.Button(parent, text=tr(text), command=command, font=(UI_FONT, 13, "bold"), bg=color, fg="white",
                          activebackground="#1e3a8a", activeforeground="white", relief="flat", cursor="hand2",
                          width=20, height=2, bd=0)
        b.grid(row=row, column=col, padx=10, pady=8)

    def build_home(self):
        home = ttk.Frame(self.nb)
        self.nb.insert(0, home, text=tr("Home"))
        self.nb.select(0)
        self.home_warning = False  # True quando la scritta in alto riguarda la protezione di Windows
        self.notice_box = None
        notice = not consent_given(self.cfg)
        if notice:  # con l'avviso in cima gli altri spazi si stringono, cosi' ci sta tutto
            box = self.notice_box = tk.Frame(home, bg="#1d4ed8")
            box.pack(fill="x", padx=20, pady=(14, 0))
            ttk.Button(box, text=tr("Accetto"), command=self.accept_privacy).pack(side="right", padx=(4, 12))
            words = tk.Label(box, text=tr(REPORT_NOTICE), font=(UI_FONT, 10), fg="white", bg="#1d4ed8",
                             justify="left", anchor="w", wraplength=600)
            words.pack(side="left", fill="x", expand=True, padx=12, pady=6)
            words.bind("<Configure>", lambda e: e.widget.config(wraplength=max(200, e.width - 8)))
        self.home_status = tk.Label(home, font=(UI_FONT, 26, "bold"), fg="white", bg="#16a34a",
                                    pady=10 if notice else 22)
        self.home_status.pack(fill="x", padx=20, pady=(10 if notice else 20, 0))
        self.home_sub = tk.Label(home, font=(UI_FONT, 11), fg="white", bg="#16a34a", pady=8, wraplength=960)
        self.home_sub.pack(fill="x", padx=20)
        for label in (self.home_status, self.home_sub):
            label.bind("<Button-1>", lambda _e: self.home_click())
        grid = self.home_grid = ttk.Frame(home)
        grid.pack(pady=10 if notice else 24)
        self.big_button(grid, "Scansione rapida", lambda: self.go_scan(True), 0, 0)
        self.big_button(grid, "Scansione completa", lambda: self.go_scan(False), 0, 1)
        self.big_button(grid, "Scegli cartella", self.scan_folder_dialog, 0, 2)
        self.big_button(grid, "Aggiorna", self.go_update, 1, 0, "#475569")
        self.big_button(grid, "Quarantena", self.open_quarantine, 1, 1, "#475569")
        self.big_button(grid, "Cronologia", lambda: self.nb.select(self.history_tab), 1, 2, "#475569")
        self.big_button(grid, "Controllo del PC", lambda: self.open_tool("check"), 2, 0, "#0f766e")
        self.big_button(grid, "Programmi all'avvio", lambda: self.open_tool("startup"), 2, 1, "#0f766e")
        self.big_button(grid, "Pulizia", lambda: self.open_tool("temp"), 2, 2, "#0f766e")
        self.big_button(grid, "Analizza un file", lambda: self.open_tool("file"), 3, 0, "#6d28d9")
        self.big_button(grid, "Connessioni di rete", lambda: self.open_tool("net"), 3, 1, "#6d28d9")
        self.big_button(grid, "Estensioni browser", lambda: self.open_tool("ext"), 3, 2, "#6d28d9")
        self.big_button(grid, "File sospetti", self.open_suspects, 4, 1, "#b45309")
        if LANG != "it":
            fit_buttons(self, grid.winfo_children(), 20, (UI_FONT, 13, "bold"))
        self.home_info = ttk.Label(home, justify="center", wraplength=1000)
        self.home_info.pack(pady=8)

    def go_scan(self, quick):
        self.nb.select(self.scan_tab)
        if quick:
            self.start_scan(True)
        else:
            self.full_scan()

    def scan_folder_dialog(self):
        d = filedialog.askdirectory()
        if d:
            self.path_var.set(clean_path(d))
            self.nb.select(self.scan_tab)
            self.start_scan(False, kind="Personalizzata")

    def go_update(self):
        self.nb.select(self.upd_tab)
        self.manual_update()

    def home_click(self):
        if self.home_action == "guardia":
            self.guard_window()
        elif self.worker and self.worker.is_alive():
            self.nb.select(self.scan_tab if self.worker_kind == "scansione" else self.upd_tab)
        elif self.home_warning:
            try:
                os.startfile("windowsdefender:")  # la finestra Sicurezza di Windows
            except (AttributeError, OSError) as e:
                debug(f"apertura Sicurezza di Windows: {e}")
        elif self.home_action == "aggiorna":
            self.go_update()
        elif suspects_load():
            self.open_suspects()

    def health(self, suspects):
        """Come sta la protezione, qualunque cosa il programma stia facendo:
        (colore, titolo, spiegazione, cosa apre un clic)."""
        if not find_clam_tool("clamscan") or (os.name == "nt" and not find_clam_tool("clamd")):
            return "rosso", "Protezione incompleta", "Motore non trovato: rilancia l'installazione.", "motore"
        if self.guard_held:
            return "rosso", "Programmi in pausa", ("La guardia documenti ha fermato un programma: clicca qui per "
                                                   "decidere."), "guardia"
        if any(os.path.isfile(item[0]) for item in pending_load()):
            return "rosso", "Minaccia da isolare", ("Un file pericoloso è ancora al suo posto: riavvia il "
                                                    "computer."), ""
        if Engine.broken >= 2:
            return "rosso", "Il motore non parte", ("Riavvia il computer; se continua, rilancia "
                                                    "l'installazione."), ""
        if database_missing():
            return "rosso", "Firme del motore mancanti", "Clicca qui per aggiornare.", "aggiorna"
        if realtime_protection() == "problema":
            return "rosso", "Controlla la protezione", ("Windows segnala un problema con l'antivirus in tempo "
                                                        "reale: clicca qui per aprire Sicurezza di Windows."), "windows"
        last = self.cfg["last_freshclam"]
        if last != "mai" and is_stale(last, 24 * 7):
            return "rosso", "Protezione non aggiornata", ("Le firme non si aggiornano da più di una settimana: "
                                                          "clicca qui per aggiornare."), "aggiorna"
        if suspects:
            return "giallo", "File da controllare", (f"{len(suspects)} file sospetti: clicca qui per "
                                                     "vederli."), ""
        if is_stale(last, 48):
            return "giallo", "Aggiornamento necessario", "Clicca qui per aggiornare.", "aggiorna"
        return "verde", "\u2714  Sei protetto", "Esegui una scansione quando vuoi controllare il computer.", ""

    def show_tray_state(self, level, title):
        """L'icona vicino all'orologio: verde se va tutto bene, gialla se c'e' qualcosa da controllare, rossa se
        la protezione ha un problema."""
        text = tr("Mio Antivirus - protezione attiva") if level == "verde" else f"Mio Antivirus - {tr(title)}"
        if (level, text) == self.tray_shown:
            return
        try:
            if self.tray:
                self.tray.icon = tray_image(level)
                self.tray.title = text[:127]  # Windows non ne mostra di piu'
            if level != self.tray_shown[0]:
                debug(f"[icona] {level}: {title}")
            self.tray_shown = (level, text)
        except Exception as e:
            debug(f"icona: {e!r}")

    def refresh_home(self):
        self.after(3000, self.refresh_home)  # subito: un errore non deve fermare l'aggiornamento
        self.paint_home()

    def paint_home(self):
        suspects = suspects_load()
        level, title, sub, action = self.health(suspects)
        self.show_tray_state(level, title)
        busy = action not in ("motore", "guardia")  # questi due si vedono anche mentre sta lavorando
        color = HOME_COLORS[level]
        if busy and self.worker and self.worker.is_alive():
            color, action = "#2563eb", ""
            if self.worker_kind == "scansione":
                title, sub = "Scansione in corso...", "Puoi seguirla nella sua scheda."
            else:
                title, sub = "Aggiornamenti in corso...", "Puoi seguirli nella sua scheda."
        elif busy and self.restart_to:
            waiting = self.restart_blocked()
            color, title, action = "#2563eb", f"Nuova versione {self.restart_to}", ""
            sub = ("La installo e mi riavvio da solo: un attimo." if not waiting else
                   "Si installa da sola quando chiudi la finestra." if waiting == "risultati" else
                   "Si installa da sola appena finisce quello che stai facendo.")
        self.home_action, self.home_warning = action, action == "windows"
        self.home_status.config(text=tr(title), bg=color)
        self.home_sub.config(text=tr(sub), bg=color)
        ids = {f["id"] for f in self.active_feeds()}
        known = sum(n for i, n in list(self.cfg.get("feed_counts", {}).items()) if i in ids)
        info = [tr(f"Ultimo aggiornamento: {self.cfg['last_freshclam']}     "
                   f"Ultima scansione rapida: {self.cfg['last_quick']}     "
                   f"Minacce note: {known:,}")]
        if self.last_auto:
            info.append(tr(f"Ultimo controllo automatico: {self.last_auto}"))
        if self.just_updated:
            info.append(tr(f"Programma appena aggiornato alla versione {APP_VERSION}."))
        self.home_info.config(text="\n".join(info))

    def build_history(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text=tr("Cronologia"))
        self.history_tab = tab
        cols = ("data", "tipo", "percorso", "file", "segnalati", "isolati", "durata")
        tv = ttk.Treeview(tab, columns=cols, show="headings")
        for c, w in zip(cols, (130, 130, 290, 80, 85, 70, 80)):
            tv.heading(c, text=tr(c.capitalize()))
            tv.column(c, width=w, anchor="w")
        fit_headings(self, tv)
        tv.pack(fill="both", expand=True, padx=8, pady=8)
        self.history_tree = tv
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=8, pady=(0, 8))
        self.history_info = ttk.Label(row)
        self.history_info.pack(side="right")
        ttk.Button(row, text=tr("Dettagli"), command=self.history_details).pack(side="left", padx=(0, 8))
        tv.bind("<Double-1>", lambda _e: tv.selection() and self.history_details())
        ttk.Button(row, text=tr("Salva rapporto..."), command=self.save_report).pack(side="left")
        ttk.Button(row, text=tr("Cancella cronologia"), command=self.clear_history).pack(side="left", padx=8)
        self.refresh_history()

    def refresh_history(self):
        tv = self.history_tree
        tv.delete(*tv.get_children())
        self.history_rows = entries = history_load()
        for number, e in reversed(list(enumerate(entries))):
            update = e["kind"] == "Aggiornamento"
            tv.insert("", "end", iid=str(number), values=(e["date"], tr(e["kind"]), tr(e["target"]),
                                         "-" if update else f"{e['files']:,}",
                                         "-" if update else len(e["threats"]),
                                         "-" if update else e["quarantined"], fmt_time(e["seconds"])))
        today = [e for e in entries if e["kind"] == "Aggiornamento" and e["date"].startswith(time.strftime("%Y-%m-%d"))]
        self.history_info.config(text=tr(f"Aggiornamenti di oggi: {sum(e.get('volte', 1) for e in today)}")
                                      + (tr(f"  (ultimo alle {today[-1]['date'][-5:]})") if today else ""))

    def save_report(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="rapporto_antivirus.txt",
                                            filetypes=[(tr("Testo"), "*.txt")])
        if path:
            try:
                Path(path).write_text(report_text(history_load()), encoding="utf-8-sig")
            except OSError as e:
                messagebox.showerror(tr("Rapporto"), str(e))

    def clear_history(self):
        if messagebox.askyesno(tr("Cronologia"), tr("Cancellare tutta la cronologia?")):
            try:
                HISTORY_FILE.unlink()
            except OSError:
                pass
            self.refresh_history()

    # ---- file sospetti
    def open_suspects(self):
        win = getattr(self, "susp_win", None)
        if win is not None and win.winfo_exists():
            win.lift()
            self.refresh_suspects()
            return
        win = tk.Toplevel(self)
        win.configure(bg=ttk.Style(self).lookup(".", "background"))
        win.title(tr("File sospetti"))
        win.geometry("1040x440")
        self.susp_win = win
        ttk.Label(win, wraplength=1000, text=tr("File segnalati che NON sono stati spostati. Decidi tu: se ti fidi "
                  "segnalalo come sicuro, altrimenti mettilo in quarantena o eliminalo.")).pack(anchor="w", padx=8,
                                                                                               pady=8)
        cols = ("data", "file", "fonte", "rilevato", "motivo")
        row = ttk.Frame(win)
        row.pack(side="bottom", fill="x", padx=8, pady=8)
        tv = ttk.Treeview(win, columns=cols, show="headings", selectmode="extended")
        for c, w, t in zip(cols, (130, 340, 120, 240, 190),
                           ("Data", "File", "Fonte", "Cosa e' stato rilevato", "Perche' non isolato")):
            tv.heading(c, text=tr(t))
            tv.column(c, width=w, anchor="w")
        fit_headings(self, tv)
        tv.pack(fill="both", expand=True, padx=8)
        self.susp_tree = tv
        for text, action in (("E' sicuro", "safe"), ("Metti in quarantena", "quarantine"),
                             ("Elimina file", "delete"), ("Apri cartella", "folder"), ("Controlla online", "online")):
            ttk.Button(row, text=tr(text), command=lambda a=action: self.suspect_action(a)).pack(side="left", padx=3)
        ttk.Button(row, text=tr("Chiudi"), command=win.destroy).pack(side="right")
        self.refresh_suspects()

    def refresh_suspects(self):
        items = suspects_load()
        self.btn_susp.config(text=tr(f"File sospetti ({len(items)})"))
        win = getattr(self, "susp_win", None)
        if win is None or not win.winfo_exists():
            return
        self.susp_tree.delete(*self.susp_tree.get_children())
        self.susp_rows = {}
        for n, i in enumerate(reversed(items)):
            self.susp_tree.insert("", "end", iid=str(n),
                                  values=(i["date"], i["path"], tr(i["source"]), tr(i["detail"]), tr(i["note"])))
            self.susp_rows[str(n)] = (i["date"], i["path"], i["source"], i["detail"], i["note"])

    def suspect_action(self, action):
        chosen = [getattr(self, "susp_rows", {}).get(i) or self.susp_tree.item(i, "values")
                  for i in self.susp_tree.selection()]
        if not chosen:
            messagebox.showinfo(tr("File sospetti"), tr("Seleziona prima un file."), parent=self.susp_win)
            return
        if action == "folder":
            folder = os.path.dirname(chosen[0][1])
            try:
                open_path(folder)
            except OSError as e:
                messagebox.showerror(tr("Apri cartella"), str(e), parent=self.susp_win)
            return
        if action == "online":  # la pagina con l'analisi completa: si cerca per impronta, il file non parte
            for row in chosen[:5]:
                try:
                    webbrowser.open("https://www.virustotal.com/gui/file/" + hash_sha256(str(row[1])))
                except OSError as e:
                    messagebox.showerror(tr("Controlla online"), str(e), parent=self.susp_win)
            return
        question = {"safe": "Segnare come sicuri {} file? Non verranno piu' segnalati.",
                    "quarantine": "Mettere in quarantena {} file?",
                    "delete": "Eliminare DEFINITIVAMENTE {} file? Non si puo' annullare."}[action]
        if not messagebox.askyesno(tr("Conferma"), tr(question.format(len(chosen))), parent=self.susp_win):
            return
        errors = []
        for _, path, source, detail, _ in chosen:
            path = str(path)
            try:
                if action == "safe":
                    allow_add(hash_sha256(path))
                    detection_add(path, source, detail, "segnato come sicuro da chi usa il computer", kind="utente")
                elif is_protected(path):
                    errors.append(tr(f"{path}: e' un file di Windows, non lo tocco" if os.name == "nt" else
                                     f"{path}: e' un file di sistema, non lo tocco"))
                    continue
                elif action == "quarantine":
                    status = self.try_quarantine(path, source, detail, count=False)
                    if status != "IN QUARANTENA":
                        errors.append(f"{path}: {tr(status)}")
                        continue
                else:
                    kill_processes_for(path)
                    writable(path)
                    os.remove(path)
                    disable_autostart_for(path)
                suspects_remove(path)
            except OSError as e:
                debug(f"[sospetti] {action} {path}: {e}")
                hint = " (serve l'amministratore, oppure il file e' in uso)" if isinstance(e, PermissionError) else ""
                errors.append(f"{path}: {e.strerror or e}{tr(hint)}")
        debug(f"[sospetti] {action}: {len(chosen) - len(errors)} file, {len(errors)} errori")
        self.refresh_quar_count()
        if errors:
            messagebox.showwarning(tr("File sospetti"), "\n".join(errors), parent=self.susp_win)

    # ---- autodifesa
    def defense_apply(self):
        """Accende l'autodifesa (sempre attiva: non c'e' un interruttore)."""
        on = self.cfg.get("auto_defense", True)
        if protect_process(on):
            debug(f"[autodifesa] {'attiva' if on else 'spenta'}")
        if on:
            self.guardian_start()
        else:
            self.guardian_dismiss()

    def guardian_start(self):
        """Il secondo processo, che riapre il programma se si chiude all'improvviso."""
        if self.quitting or not self.cfg.get("auto_defense", True):
            return
        self.guardian_starts = [t for t in self.guardian_starts if time.time() - t < 600]
        if len(self.guardian_starts) >= 10 or (self.guardian_starts and time.time() - self.guardian_starts[-1] < 30):
            return  # appena avviato ci mette qualche secondo a farsi vedere
        if guardian_present():
            return
        self.guardian_dismiss()  # la linea di quello di prima
        self.guardian_starts.append(time.time())
        try:
            self.guardian = subprocess.Popen(helper_command(GUARDIAN_ARG), stdin=subprocess.PIPE,
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                             creationflags=NO_WINDOW).stdin
        except OSError as e:
            debug(f"[autodifesa] guardiano non avviato: {e!r}")

    def guardian_dismiss(self):
        """Saluta il guardiano: la chiusura che segue e' voluta."""
        pipe, self.guardian = self.guardian, None
        if pipe:
            try:
                pipe.write(GUARDIAN_BYE)
                pipe.close()
            except (OSError, ValueError) as e:
                debug(f"[autodifesa] saluto non riuscito: {e!r}")

    def guardian_tick(self):
        self.guardian_start()  # se qualcuno l'ha chiuso, riparte
        self.after(5000, self.guardian_tick)

    # ---- guardia documenti
    def document_loop(self):
        """Tiene d'occhio le esche e le rinomine a raffica."""
        if self.stop_event_watch.wait(20):
            return
        watch, checked = None, 0.0
        while not self.stop_event_watch.wait(GUARD_POLL):
            try:
                if not self.cfg.get("auto_guard", True):
                    if watch:
                        watch.remove()
                        watch = None
                    self.stop_event_watch.wait(2)
                    continue
                if watch is None:
                    self.firme.ready()  # la prima prova delle firme non deve cadere durante un allarme
                    self.proc_tools = self.proc_tools or (WindowsProcesses() if os.name == "nt" else
                                                          NoProcesses() if MAC else LinuxProcesses())
                    checked = time.time()
                    watch = DocumentWatch(guarded_folders(), write=not folders_already_protected())
                    debug(f"[guardia documenti] attiva: {len(watch.decoys)} esche in "
                          f"{len({os.path.dirname(p) for p in watch.decoys})} cartelle, nessuna sul Desktop")
                elif time.time() - checked > 600:  # la Protezione cartelle puo' essere stata accesa o spenta
                    checked = time.time()
                    write = not folders_already_protected()
                    if write and not watch.write:
                        watch.write = True
                        watch.create()
                    watch.write = write
                reason = watch.check()
                if reason:
                    culprit = self.guard_react(reason)
                    watch.create()
                    if not culprit:  # nessuno da fermare: non riparte subito lo stesso allarme
                        self.stop_event_watch.wait(5)
            except Exception as e:
                debug(f"[guardia documenti] {e!r}")
                self.stop_event_watch.wait(30)

    def guard_skip(self, exe):
        """Programmi che la guardia non ferma: quelli di Windows e quelli che hai riattivato tu."""
        if is_interpreter(os.path.basename(exe).lower()):
            return False
        # di Windows, dello Store o installato in Programmi: per metterlo li' servono i permessi di amministratore
        if is_protected(exe) or installed_software(exe):
            return True
        if os.path.basename(exe).lower() in ("clamd.exe", "clamscan.exe", "freshclam.exe"):  # il nostro motore
            engine = find_clam_tool("clamd")
            if engine and same_path(os.path.dirname(exe), os.path.dirname(engine)):
                return True
        trusted, places = self.cfg.get("guard_trusted") or [], self.cfg.get("guard_places") or []
        if not (trusted or places):
            return False
        try:
            return hash_sha256(exe) in trusted
        except OSError:  # non si lascia leggere: lo riconosco dal posto in cui sta, se l'avevi riattivato
            return os.path.normcase(exe) in places

    def program_signed(self, exe):
        """True se il programma ha una firma digitale valida (gli interpreti non contano)."""
        if is_interpreter(os.path.basename(exe).lower()):
            return False
        if self.firme.status(exe):  # veloce: i programmi buoni non restano fermi ad aspettare
            return True
        if not self.firme.ready():
            return bool(signer(exe))
        try:  # il controllo veloce salta i file molto grandi: qui contano anche quelli
            return os.path.getsize(exe) > SIGN_MAX and bool(firma(exe, False)[0])
        except Exception as e:
            debug(f"firma non controllata {exe}: {e!r}")
            return False

    def guard_react(self, reason):
        """Qualcosa si comporta da ransomware: metto in pausa i programmi sconosciuti che stanno scrivendo.
        Prima li fermo tutti, poi controllo le firme e riattivo quelli firmati. True se ho trovato qualcuno."""
        debug(f"[guardia documenti] allarme: {reason}")
        tools, found, stuck = self.proc_tools, [], []
        for window in (WRITE_WINDOW, 3 * WRITE_WINDOW):  # se non trovo nessuno guardo piu' a lungo: c'e' chi va piano
            writers = find_writers(tools, os.getpid(), self.guard_skip, window) if tools else []
            writers = [(p, e) for p, e in writers if p not in self.guard_allowed and p not in self.guard_held]
            paused = [(pid, exe) for pid, exe in writers if tools.suspend(pid)]
            for pid, exe in writers:
                signed = self.program_signed(exe)
                if (pid, exe) not in paused:
                    if not signed and tools.counters(pid) is not None:  # ancora aperto: gira come amministratore
                        stuck.append(exe)
                elif signed:
                    tools.resume(pid)
                else:
                    found.append((pid, exe))
            if found or stuck:
                break
        if found:
            self.guard_held.update(dict(found))
            debug(f"[guardia documenti] in pausa: {', '.join(e for _, e in found)}")
            self.q.put(("guard",))
        if stuck:
            debug(f"[guardia documenti] non si fermano: {', '.join(stuck)}")
            self.q.put(("notify", f"Guardia documenti: non riesco a fermare {os.path.basename(stuck[0])}. "
                                  "Spegni il computer."))
        if not (found or stuck or self.guard_held) and time.time() - self.guard_warned > 600:
            self.guard_warned = time.time()
            if MAC:  # qui non si puo' sapere chi sta scrivendo
                self.q.put(("notify", "Guardia documenti: qualcosa sta cambiando i tuoi file. Se non sei stato tu, "
                                      "fai una scansione."))
            else:
                self.q.put(("notify", "Guardia documenti: qualcosa sta cambiando i tuoi file, ma nessun programma "
                                      "sconosciuto sta scrivendo. Se non sei stato tu, fai una scansione."))
        return bool(found or stuck)

    def guard_window(self):
        """La finestra con i programmi messi in pausa: decide chi usa il computer."""
        if not self.guard_held:
            return
        win = self.guard_win
        if win is None or not win.winfo_exists():
            win = self.guard_win = tk.Toplevel(self)
            win.title(tr("Guardia documenti"))
            win.configure(bg=ttk.Style(self).lookup(".", "background"))
            win.protocol("WM_DELETE_WINDOW", win.bell)  # va scelto: finche' non scegli restano in pausa
            ttk.Label(win, text=tr("Un programma stava modificando i tuoi documenti: l'ho messo in pausa."),
                      font=(UI_FONT, 13, "bold"), wraplength=760).pack(anchor="w", padx=12, pady=(12, 4))
            ttk.Label(win, text=tr("Finché non scegli resta fermo. Se non lo riconosci, chiudilo."),
                      wraplength=760).pack(anchor="w", padx=12, pady=(0, 8))
            row = ttk.Frame(win)
            row.pack(side="bottom", fill="x", padx=12, pady=10)
            self.guard_tree = ttk.Treeview(win, columns=("a", "b"), show="headings", selectmode="extended", height=5)
            for column, title, width in (("a", "Programma", 190), ("b", "Percorso", 570)):
                self.guard_tree.heading(column, text=tr(title))
                self.guard_tree.column(column, width=width, anchor="w")
            fit_headings(self, self.guard_tree)
            self.guard_tree.pack(fill="both", expand=True, padx=12)
            for text, block in (("Chiudi e metti in quarantena", True), ("È un mio programma: riattivalo", False)):
                ttk.Button(row, text=tr(text), command=lambda b=block: self.guard_decide(b)).pack(side="left", padx=3)
            win.attributes("-topmost", True)
            win.update_idletasks()
            win.geometry(f"+{max(0, (win.winfo_screenwidth() - win.winfo_reqwidth()) // 2)}"
                         f"+{max(0, (win.winfo_screenheight() - win.winfo_reqheight()) // 3)}")
        self.guard_tree.delete(*self.guard_tree.get_children())
        for pid, exe in list(self.guard_held.items()):
            self.guard_tree.insert("", "end", iid=str(pid), values=(os.path.basename(exe), exe))
        self.guard_tree.selection_set(self.guard_tree.get_children())
        win.deiconify()
        win.lift()

    def guard_decide(self, block):
        started, threats = time.time(), []
        for iid in self.guard_tree.selection():
            pid = int(iid)
            exe = self.guard_held.pop(pid, None)
            if exe is None:
                continue
            if block:
                status = self.guard_block(pid, exe)
            else:
                self.proc_tools.resume(pid)
                if is_interpreter(os.path.basename(exe).lower()):
                    self.guard_allowed.add(pid)  # solo questa volta: puo' eseguire qualunque cosa
                else:
                    self.guard_trust(exe)
                detection_add(exe, "Guardia documenti", "stava modificando i tuoi documenti",
                              "riattivato da chi usa il computer", kind="utente")
                status = "Riattivato da te"
            threats.append(dict(path=exe, detail="stava modificando i tuoi documenti", status=status))
            self.log(f"!!! TROVATO [Guardia documenti] {exe}  ->  stava modificando i tuoi documenti  [{status}]")
        if not threats:
            return
        history_add(dict(date=time.strftime("%Y-%m-%d %H:%M"), kind="Guardia documenti", target=threats[0]["path"],
                         files=len(threats), threats=threats,
                         quarantined=sum(t["status"] == "IN QUARANTENA" for t in threats),
                         seconds=int(time.time() - started)))
        self.refresh_history()
        self.refresh_quar_count()
        if self.guard_held:
            self.guard_window()
        elif self.guard_win is not None and self.guard_win.winfo_exists():
            self.guard_win.destroy()

    def guard_block(self, pid, exe):
        """Chiude il programma e mette in quarantena il suo file; per un interprete, lo script che eseguiva."""
        targets = [exe]
        if is_interpreter(os.path.basename(exe).lower()):  # l'interprete non si tocca
            targets = [f for f in command_files(command_line(pid)) if not same_path(f, exe)]
        self.proc_tools.kill(pid)
        status = "Programma chiuso"
        for path in targets:
            if os.path.isfile(path) and not is_protected(path):
                status = self.try_quarantine(path, "Guardia documenti", "stava modificando i tuoi documenti",
                                             count=False)
        return status

    def guard_trust(self, exe):
        try:
            sha = hash_sha256(exe)
        except OSError:  # il file non si lascia leggere: ricordo dove sta
            place = os.path.normcase(exe)
            self.cfg["guard_places"] = [p for p in self.cfg.get("guard_places") or [] if p != place][-49:] + [place]
            save_config(self.cfg)
            return
        self.cfg["guard_trusted"] = [s for s in self.cfg.get("guard_trusted") or [] if s != sha][-199:] + [sha]
        save_config(self.cfg)

    def history_details(self):
        sel = self.history_tree.selection()
        if not sel:
            messagebox.showinfo(tr("Cronologia"), tr("Seleziona prima una riga."))
            return
        entry = self.history_rows[int(sel[0])]
        win = tk.Toplevel(self)
        win.configure(bg=ttk.Style(self).lookup(".", "background"))
        win.title(tf("{0} del {1}", tr(entry["kind"]), entry["date"]))
        win.geometry("900x360")
        box = ScrolledText(win, wrap="word")
        box.pack(fill="both", expand=True, padx=8, pady=8)
        lines = [f"{tr(entry['kind'])}  -  {entry['date']}", tf("Percorso: {0}", tr(entry["target"])), ""]
        if entry["kind"] != "Aggiornamento":
            lines += [tf("* {0}\n    rilevato: {1}\n    esito: {2}", t["path"], tr(t["detail"]), tr(t["status"]))
                      for t in entry["threats"]] or [tr("Nessun file segnalato.")]
        box.insert("end", "\n".join(lines))
        box.config(state="disabled")

    # ---- strumenti
    def build_tools(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text=tr("Strumenti"))
        self.tools_tab = tab
        top = ttk.Frame(tab)
        top.pack(fill="x")
        side = ttk.Frame(top)  # scelta della lingua, in alto a destra
        side.pack(side="right", anchor="n", padx=(8, 12), pady=(10, 0))
        ttk.Label(side, text=tr("Lingua:")).pack(side="left", padx=(0, 6))
        self.lang_box = ttk.Combobox(side, values=[name for _, name in LANGUAGES], state="readonly", width=12)
        self.lang_box.set(dict(LANGUAGES)[LANG])
        self.lang_box.bind("<<ComboboxSelected>>",
                           lambda _e: self.change_language(LANGUAGES[self.lang_box.current()][0]))
        self.lang_box.pack(side="left")
        left = ttk.Frame(top)
        left.pack(side="left", fill="x", expand=True)
        groups = ((("Controllo del PC", "check"), ("Programmi all'avvio", "startup"),
                   ("Programmi in esecuzione", "proc"), ("Pulizia file temporanei", "temp")),
                  (("Analizza un file", "file"), ("Connessioni di rete", "net"), ("Estensioni del browser", "ext")),
                  (("Protezione web", "web"), ("Protezione cartelle", "folders")))
        for group in groups if os.name == "nt" else groups[:2]:  # le due protezioni sono funzioni di Windows
            row = ttk.Frame(left)
            row.pack(fill="x", padx=8, pady=(8, 0))
            for text, name in group:
                ttk.Button(row, text=tr(text), command=lambda n=name: self.open_tool(n)).pack(side="left", padx=3)
        self.tool_title = ttk.Label(tab, text=tr("Scegli uno strumento."), font=(UI_FONT, 11, "bold"))
        self.tool_title.pack(anchor="w", padx=10, pady=(14, 0))
        self.tool_tree = ttk.Treeview(tab, columns=("a", "b", "c", "d"), show="headings")
        self.tool_tree.pack(fill="both", expand=True, padx=8, pady=6)
        self.tool_actions = ttk.Frame(tab)
        self.tool_actions.pack(fill="x", padx=8, pady=(0, 8))
        self.tool_name, self.tool_rows, self.tool_busy = "", [], False

    def tool_columns(self, titles, widths):
        for c, t, w in zip(("a", "b", "c", "d"), titles, widths):
            self.tool_tree.heading(c, text=tr(t))
            self.tool_tree.column(c, width=w, anchor="w")
        fit_headings(self, self.tool_tree)

    def open_tool(self, name):
        self.nb.select(self.tools_tab)
        debug(f"[strumento] {name}")
        if self.tool_busy:
            return
        if name in ("web", "folders") and os.name != "nt":
            self.tool_title.config(text=tr("Questo strumento funziona solo su Windows."))
            return
        target = None
        if name == "file":
            target = filedialog.askopenfilename(title=tr("Scegli il file da analizzare"))
            if not target:
                return
            target = clean_path(target)
        self.tool_name, self.tool_busy = name, True
        self.tool_tree.delete(*self.tool_tree.get_children())
        for w in self.tool_actions.winfo_children():
            w.destroy()
        self.tool_title.config(text=tr("Controllo in corso, attendi..."))

        def work():
            try:
                if name == "check":
                    rows = security_checks()
                elif name == "startup":
                    items = startup_list()
                    paths = []
                    for item in items:
                        command = autostart_command(item)
                        files = command_files(command)
                        # con un interprete di Windows conta lo script o la libreria, non l'interprete
                        paths.append((files[-1] if uses_script_host(command) else files[0]) if files
                                     else exe_from_command(command))
                    sig = signatures(paths)
                    rows = [(item, p, sig.get(p)) for item, p in zip(items, paths)]
                elif name == "proc":
                    items = process_list()
                    sig = signatures([p for _, _, p in items])
                    rows = [(i, n, p, sig.get(p)) for i, n, p in items]
                elif name == "web":
                    rows = [web_protection_on()]
                elif name == "folders":
                    rows = [folder_protection_on()]
                elif name == "file":
                    rows = self.analyze_file(target)
                elif name == "ext":
                    rows = browser_extensions()
                elif name == "net":
                    items = network_connections()
                    sig = signatures([p for _, _, p in items])
                    rows = [(i, n, p, sig.get(p)) for i, n, p in items]
                else:
                    rows = temp_files(tempfile.gettempdir())
            except Exception as e:
                debug(f"strumento {name}: {e!r}")
                rows = None
            self.q.put(("tool", name, rows))
        threading.Thread(target=work, daemon=True).start()

    def tool_button(self, text, command):
        ttk.Button(self.tool_actions, text=tr(text), command=command).pack(side="left", padx=3)

    def tool_show(self, name, rows):
        self.tool_busy = False
        if rows is None:
            self.tool_title.config(text=tr("Non sono riuscito a completare il controllo."))
            return
        self.tool_rows = rows
        tv = self.tool_tree
        sign = {True: tr("firmato"), False: tr("NON firmato"), None: "-"}
        if name == "check":
            self.tool_columns(("Controllo", "Esito", "Dettaglio", ""), (300, 90, 480, 10))
            for title, ok, detail in rows:
                tv.insert("", "end",
                          values=(tr(title), tr("\u2714 OK" if ok else "\u26a0 Attenzione"), tr(detail), ""))
            self.tool_title.config(text=tr(f"Controllo del PC: {sum(not r[1] for r in rows)} punti da sistemare."))
        elif name == "startup":
            self.tool_columns(("Nome", "Stato", "Firma", "Percorso"), (220, 240, 100, 380))
            for i, (item, path, ok) in enumerate(rows):
                state = f"{tr('attivo' if item['active'] else 'disattivato')} ({tr(item['where'])})"
                tv.insert("", "end", iid=str(i), values=(item["name"], state, sign[ok], path))
            self.tool_title.config(text=tr("Programmi che partono con Windows. Controlla quelli NON firmati."
                                           if os.name == "nt" else
                                           "Programmi che si avviano da soli. Controlla quelli che non riconosci."))
            self.tool_button("Disattiva", lambda: self.toggle_startup(False))
            self.tool_button("Riattiva", lambda: self.toggle_startup(True))
            self.tool_button("Scansiona il file", self.scan_tool_selection)
        elif name in ("web", "folders"):
            on = rows[0]
            what, text = (("Protezione web", "Blocca i siti pericolosi noti usando un servizio pubblico di "
                                              "filtraggio: le richieste dei nomi dei siti passano da li'.")
                          if name == "web" else
                          ("Protezione cartelle", "Impedisce ai programmi sconosciuti di modificare Documenti, "
                                                  "Immagini e altre cartelle. Puo' bloccare anche giochi o "
                                                  "programmi legittimi."))
            self.tool_columns((what, "Stato", "", ""), (760, 160, 10, 10))
            for i, line in enumerate(wrap_text(self, tr(text), 740)):
                state = tr("ATTIVA" if on else "spenta") if i == 0 else ""
                tv.insert("", "end", values=(line, state, "", ""))
            self.tool_title.config(text=f"{tr(what)}: {tr('attiva' if on else 'spenta')}")
            self.tool_button("Disattiva" if on else "Attiva", lambda: self.toggle_shield(name, not on))
        elif name == "file":
            self.refresh_history()
            self.tool_columns(("Informazione", "Risultato", "", ""), (250, 730, 10, 10))
            for k, v in rows:
                tv.insert("", "end", values=(tr(k), tr(v), "", ""))
            self.tool_title.config(text=tr("Analisi del file."))
        elif name == "ext":
            self.tool_columns(("Estensione", "Browser", "Rischio", "Cosa puo' fare"), (300, 90, 80, 500))
            for browser, n, risk, detail in rows:
                tv.insert("", "end", values=(n, browser, tr(risk), tr(detail)))
            self.tool_title.config(text=tr(f"{len(rows)} estensioni. Rimuovi dal browser quelle che non riconosci."
                                           if rows else "Nessuna estensione trovata."))
        elif name == "net":
            self.tool_columns(("Programma e indirizzo", "PID", "Firma", "Percorso"), (330, 70, 100, 440))
            for i, (pid, n, path, ok) in enumerate(sorted(rows, key=lambda r: trusted_row(r[3], r[2]))):
                tv.insert("", "end", iid=str(i), values=(n, pid, sign[ok], path))
            self.tool_title.config(
                text=tr(f"{len(rows)} connessioni attive (in cima quelle di programmi senza firma)." if os.name == "nt"
                        else f"{len(rows)} connessioni attive (in cima quelle di programmi non di sistema)."))
            self.tool_button("Termina", self.kill_selected)
            self.tool_button("Scansiona il file", self.scan_tool_selection)
        elif name == "proc":
            self.tool_columns(("Nome", "PID", "Firma", "Percorso"), (220, 70, 100, 550))
            for i, (pid, n, path, ok) in enumerate(sorted(rows, key=lambda r: (trusted_row(r[3], r[2]),
                                                                               r[1].lower()))):
                tv.insert("", "end", iid=str(i), values=(n, pid, sign[ok], path))
            self.tool_title.config(text=tr("Programmi in esecuzione (in cima quelli senza firma valida)."
                                           if os.name == "nt" else
                                           "Programmi in esecuzione (in cima quelli non di sistema)."))
            self.tool_button("Termina", self.kill_selected)
            self.tool_button("Scansiona il file", self.scan_tool_selection)
        else:
            self.tool_columns(("File temporaneo", "Dimensione", "", ""), (700, 120, 10, 10))
            for path, size in sorted(rows, key=lambda r: -r[1])[:500]:
                tv.insert("", "end", values=(path, fmt_size(size), "", ""))
            self.tool_title.config(text=tr(f"{len(rows):,} file temporanei piu' vecchi di un giorno: "
                                           f"{fmt_size(sum(r[1] for r in rows))} recuperabili."))
            if rows:
                self.tool_button("Elimina questi file temporanei", self.clean_temp)

    def toggle_shield(self, name, enable):
        question = ("Cambiare le impostazioni di rete?" if name == "web" else
                    "Cambiare la protezione delle cartelle di Windows?")
        if not messagebox.askyesno(tr("Conferma"), tr(question) + "\n"
                                   + tr("Windows chiedera' il permesso di amministratore.")):
            return
        script = ((DNS_ON if enable else DNS_OFF) if name == "web" else
                  f"Set-MpPreference -EnableControlledFolderAccess {'Enabled' if enable else 'Disabled'}")

        def work():
            try:
                run_admin(script)
            except Exception as e:
                debug(f"protezione {name}: {e!r}")
            self.q.put(("cmd", "tool", name))  # rilegge lo stato reale
        threading.Thread(target=work, daemon=True).start()

    # ---- aggiornamento del programma e riavvio
    def check_program(self, gap=0):
        """Cerca in sottofondo una versione nuova (non piu' di una volta ogni gap secondi)."""
        if self._checking or not UPDATE_CONF.exists() or time.time() - self._checked_at < gap:
            return
        self._checking, self._checked_at = True, time.time()
        threading.Thread(target=self.program_update, daemon=True).start()

    def program_update(self):
        try:
            version = fetch_update()
            if version:
                self.q.put(("log", f"Scaricata la versione {version} del programma.", "upd"))
            if version is False and self._offline_tries < 5:  # appena acceso il PC: tra due minuti, non due ore
                self._offline_tries += 1
                self._checked_at = time.time() - PROGRAM_CHECK_HOURS * 3600 + 120
            elif version is not False:
                self._offline_tries = 0
        finally:
            self.q.put(("versione",))
        self.apply_safe(fetch_safe_list())
        self.apply_threats(fetch_threat_list())

    def apply_safe(self, new):
        """Falsi allarmi appena verificati: li tolgo dai File sospetti e dico quali si possono ripristinare."""
        if not new:
            return
        gone = 0
        for item in suspects_load():
            try:
                if hash_sha256(item["path"]) in new:
                    suspects_remove(item["path"])
                    gone += 1
            except OSError:
                pass
        held = sum(1 for it in quar_load() if quar_sha(it) in new)
        debug(f"[falsi allarmi] elenco aggiornato: {gone} tolti dai sospetti, {held} in quarantena")
        if gone:
            self.q.put(("notify", f"Falsi allarmi verificati: tolti dai File sospetti {gone} file."))
        if held:
            self.q.put(("notify", f"Falsi allarmi verificati: {held} file in quarantena si possono ripristinare."))
        self.q.put(("quarcount",))

    def apply_threats(self, new):
        """Minacce appena verificate dal creatore: ricarico gli elenchi e isolo quelle gia' tra i File sospetti."""
        if not new:
            return
        self.index = None
        held, safe = 0, safe_hashes()
        for item in suspects_load():
            path = item["path"]
            try:
                sha = hash_sha256(path)
            except OSError:
                continue
            if sha not in new or sha in safe or is_protected(path) or signer(path) == "microsoft":
                continue
            status = self.try_quarantine(path, item.get("source", "Elenco minacce"), "Minaccia verificata",
                                         count=False)
            held += status == "IN QUARANTENA"
        debug(f"[minacce verificate] elenco aggiornato: {len(new)} nuove, {held} messe in quarantena")
        if held:
            self.q.put(("notify", f"Minacce verificate dal creatore: {held} file messi in quarantena."))
            self.q.put(("quarcount",))

    # ---- rilevamenti segnalati in automatico
    def flush_detections(self):
        """Manda le schede in attesa: solo dopo "Accetto" e quando non c'e' una scansione in corso."""
        if (self._reporting or not consent_given(self.cfg) or time.time() < self._report_wait
                or (self.worker and self.worker.is_alive() and self.worker_kind == "scansione")
                or (self.cfg.get("report_backfill") and not detections_queue())):
            return
        self._reporting = True
        threading.Thread(target=self.report_detections, daemon=True).start()

    def report_detections(self):
        try:
            if not self.cfg.get("report_backfill"):
                detections_backfill()
                self.cfg["report_backfill"] = True
                save_config(self.cfg)
            batch = detections_queue()[:DETECT_PER_REPORT]
            if batch and detections_left_today() > 0:
                text = detection_report(batch, self.firme)
                if consent_given(self.cfg):
                    send_report(text)
                    detections_done(batch)
                    debug(f"[rilevamenti] segnalati al creatore: {len(batch)}")
        except ReportError as e:
            self._report_wait = time.time() + 3600
            debug(f"[rilevamenti] non inviati, riprovo piu' tardi: {e} ({e.__cause__!r})")
        except Exception as e:
            self._report_wait = time.time() + 3600
            debug(f"[rilevamenti] {e!r}")
        finally:
            self._reporting = False

    def daily_report(self):
        """Una volta al giorno il registro parte da solo, dopo che hai premuto "Accetto"."""
        if (self._reporting or self.cfg.get("daily_sent") == time.strftime("%Y-%m-%d")
                or not consent_given(self.cfg) or time.time() - self.launched < DAILY_AFTER
                or time.time() < self._report_wait or (self.worker and self.worker.is_alive())):
            return
        self._reporting = True
        threading.Thread(target=self.send_daily, daemon=True).start()

    def send_daily(self):
        try:
            message = report_message("Segnalazione automatica del giorno.", report_log(anonymous_log))
            if consent_given(self.cfg):
                send_report(message)
                self.cfg["daily_sent"] = time.strftime("%Y-%m-%d")
                save_config(self.cfg)
                debug("[segnalazione] automatica del giorno inviata")
        except ReportError as e:
            self._report_wait = time.time() + 3600
            debug(f"[segnalazione] automatica non inviata, riprovo piu' tardi: {e} ({e.__cause__!r})")
        except Exception as e:
            self._report_wait = time.time() + 3600
            debug(f"[segnalazione] automatica: {e!r}")
        finally:
            self._reporting = False

    def accept_privacy(self):
        """Il tasto "Accetto" dell'informativa: da qui l'invio resta sempre attivo."""
        self.cfg["privacy_ok"] = PRIVACY_VERSION
        save_config(self.cfg)
        debug("[informativa] accettata")
        if self.notice_box is not None:
            self.notice_box.destroy()
            self.notice_box = None
            self.home_status.config(pady=22)
            self.home_status.pack_configure(pady=(20, 0))
            self.home_grid.pack_configure(pady=24)
        self.flush_detections()

    def after_program_check(self, then, waited=0, limit=10000):
        """Motore e database partono solo se non sto per riavviarmi (aspetto al massimo limit millisecondi)."""
        if self._checking and waited < limit:
            self.after(250, self.after_program_check, then, waited + 250, limit)
        elif not self.restart_to:
            then()

    def on_tab(self, _event=None):
        if self.nb.select() == str(self.upd_tab):
            self.request_update(1)

    def request_update(self, wanted):
        """Aperta la scheda Aggiornamenti (1: solo quello che serve) o premuto Aggiorna (2: tutto).
        Prima cerca una versione nuova del programma; il resto parte dopo, anche passando dal riavvio."""
        self._update_wanted = max(self._update_wanted, wanted)
        self.check_program(0 if wanted == 2 else PROGRAM_CHECK_GAP)
        if not self._checking:
            self.continue_update()
        elif not (self.worker and self.worker.is_alive()):
            self.detail_lbl.config(text=tr("Controllo se c'è una versione nuova del programma..."))

    def continue_update(self):
        """Il controllo del programma e' finito: riavvio se c'e' una versione nuova, altrimenti il resto."""
        wanted, self._update_wanted = self._update_wanted, 0
        if not wanted:
            return
        if self.restart_to:  # il resto lo fa la versione nuova, appena riavviata
            text = f"Nuova versione {self.restart_to}: la installo, mi riavvio e poi aggiorno il resto."
            if not self._resume_update:
                self.ulog(text)
            self._resume_update = max(self._resume_update, wanted)
            if not (self.worker and self.worker.is_alive()):
                self.detail_lbl.config(text=tr(text))
        elif wanted == 2:
            self.run_bg(self.task_update_all)
        elif not (self.worker and self.worker.is_alive()):
            if is_stale(self.cfg.get("last_update"), 0.25) or self.rules_missing():
                self.run_bg(self.task_update_all)
            else:
                self.pbar["value"] = 100
                self.pct_lbl.config(text="100%")
                self.detail_lbl.config(text=tr("È tutto aggiornato: programma e definizioni (ultimo controllo "
                                               f"{self.cfg['last_update']})."))

    def resume_update(self, wanted):
        """Appena riavviato con la versione nuova: riprendo gli aggiornamenti chiesti."""
        if not self.hidden:
            self.nb.select(self.upd_tab)
        self._update_wanted = max(self._update_wanted, wanted)
        if not self._checking:
            self.continue_update()

    def plan_restart(self):
        """C'e' una versione nuova pronta: mi riavvio appena non interrompo nulla."""
        version = pending_version()
        # per la stessa versione ci si riavvia una volta sola: niente giri a vuoto se qualcosa va storto
        if not version or version == self.restart_to or restart_note().get("versione") == version:
            return
        planned = self.restart_to is not None
        self.restart_to = version
        debug(f"versione {version} pronta: riavvio appena possibile")
        self.paint_home()
        if not planned:
            self.after(RESTART_DELAY, self.restart_when_free)

    def restart_blocked(self):
        """Perche' non e' il momento di riavviarsi, oppure "" se si puo'."""
        if ((self.worker and self.worker.is_alive()) or self.targets or self.usb_waiting or self._arrival_busy
                or self._reporting or not self.arrivals.empty() or fullscreen_busy() or dialog_open(self)
                or any(isinstance(w, tk.Toplevel) for w in self.winfo_children())):
            return "occupato"
        if self._ran_scan and not self.hidden and not self._resume_update:  # chiesto da te: non aspetto
            return "risultati"  # non chiudo la finestra mentre guardi cosa ha trovato
        return ""

    def restart_when_free(self):
        if self.restart_blocked():
            self.after(2000, self.restart_when_free)
            return
        try:  # la finestra nuova va davanti solo se quella di adesso lo era
            front = not self.hidden and self.focus_displayof() is not None
        except (KeyError, tk.TclError):
            front = False
        try:  # senza questo appunto non mi riavvio: rischierei di farlo all'infinito
            write_atomic(RESTART_FILE, json.dumps(dict(versione=self.restart_to, da=APP_VERSION, davanti=front,
                                                       aggiorna=self._resume_update)))
        except OSError as e:
            debug(f"riavvio annullato: {e}")
            self.restart_to = None
            return
        debug(f"--- RIAVVIO per passare alla versione {self.restart_to} ---")
        self.quit_app(restart=True)

    def release_instance(self):
        """Libera la porta dell'istanza unica, cosi' la copia nuova puo' prenderla."""
        server, self.server = self.server, None
        if server:
            for close in (lambda: server.shutdown(socket.SHUT_RDWR), server.close):
                try:
                    close()
                except OSError:
                    pass

    def announce_update(self):
        text = f"Mio Antivirus si e' aggiornato alla versione {APP_VERSION}."
        self.ulog(text)
        if self.tray:
            try:
                self.tray.notify(tr(text), "Mio Antivirus")
            except Exception as e:
                debug(f"avviso: {e!r}")

    def bring_to_front(self):
        self.show_window()
        try:
            self.attributes("-topmost", True)
            self.after(400, self.attributes, "-topmost", False)
        except tk.TclError:
            pass

    def manual_update(self):
        self.request_update(2)

    def analyze_file(self, path):
        started = time.time()
        threats = []
        sha = hash_sha256(path)
        rows = [("File", path), ("Dimensione", fmt_size(os.path.getsize(path))), ("Impronta", sha)]
        signed = False
        if os.name == "nt":
            signed = is_signed(path)
            rows.append(("Firma digitale", "valida" if signed else "assente o non valida"))
        if self.engine and self.engine.start():
            try:
                sig = self.engine.scan(path)
                if sig and sig.startswith(PARTIAL):
                    rows.append(("Analisi firme", "incompleta: file troppo complesso"))
                else:
                    rows.append(("Analisi firme", f"MINACCIA: {sig}" if sig else "pulito"))
                    if sig:
                        threats.append(dict(path=path, detail=sig, status="Solo analizzato"))
            except Exception as e:
                debug(f"analisi file: {e}")
                rows.append(("Analisi firme", "non riuscita"))
            finally:
                self.engine.close_session()
        else:
            rows.append(("Analisi firme", "motore non disponibile: usa la scansione"))
        if self.second.available():
            try:
                if not self.second.applies(path, os.path.getsize(path)):
                    rows.append(("Secondo motore", "non controlla questo tipo di file (o è troppo grande)"))
                else:
                    names = self.second.scan(path)
                    rows.append(("Secondo motore", f"MINACCIA: {', '.join(names[:3])}" if names else "pulito"))
                    if names:
                        threats.append(dict(path=path, detail=names[0], status="Solo analizzato"))
            except Exception as e:
                debug(f"analisi file, secondo motore: {e}")
                rows.append(("Secondo motore", "non riuscito"))
            finally:
                if not (self.worker and self.worker.is_alive()):
                    self.second.stop()
        if self.third.available():
            try:
                with open(path, "rb") as f:
                    program = f.read(2) == b"MZ"
                if not program or not 0 < os.path.getsize(path) <= AI_MAX:
                    rows.append(("Terzo motore", "non controlla questo tipo di file (o è troppo grande)"))
                else:
                    probability = self.third.scan(path)
                    if probability is None:
                        rows.append(("Terzo motore", "non è un programma leggibile"))
                    else:
                        percent = f"{min(probability, 0.999) * 100:.1f}".replace(".", ",")
                        if probability >= AI_SOGLIA:
                            rows.append(("Terzo motore", f"SOSPETTO: somiglia a un programma dannoso ({percent}%)"))
                            if not signed:
                                threats.append(dict(path=path, detail=ai_detail(probability),
                                                    status="Solo analizzato"))
                        else:
                            rows.append(("Terzo motore", f"nessun sospetto ({percent}%)"))
            except Exception as e:
                debug(f"analisi file, terzo motore: {e}")
                rows.append(("Terzo motore", "non riuscito"))
            finally:
                if not (self.worker and self.worker.is_alive()):
                    self.third.stop()
        index = self.get_index()
        hit = any(h in index for h in hash_file(path))
        rows.append(("Elenchi di minacce", "PRESENTE tra le minacce note" if hit else
                     ("non presente" if index else "elenchi non ancora scaricati")))
        rows.append(("Catalogo file legittimi", "riconosciuto" if known_good(sha) else "non presente"))
        if sha in verified_safe():
            threats, hit = [], False
            rows.append(("Falso allarme noto", "sì: il creatore del programma l'ha controllato, è pulito"))
        if hit and not threats:
            threats.append(dict(path=path, detail="Impronta tra le minacce note", status="Solo analizzato"))
        seconds = time.time() - started
        rows.append(("Tempo impiegato", f"{seconds:.1f} s"))
        history_add(dict(date=time.strftime("%Y-%m-%d %H:%M"), kind="Analisi file", target=path, files=1,
                         threats=threats, quarantined=0, seconds=int(round(seconds))))
        debug(f"[analisi file] {path}: {'minaccia' if threats else 'pulito'} in {seconds:.1f} s")
        return rows

    # ---- segnalazione ai laboratori
    def toggle_startup(self, enabled):
        chosen = []
        for iid in self.tool_tree.selection():
            item = self.tool_rows[int(iid)][0]
            if item["active"] == enabled:
                continue
            if item["name"] == OWN_ENTRY:
                messagebox.showinfo(tr("Avvio"), tr("Questa voce serve alla protezione del programma."))
                continue
            chosen.append(item)
        if not chosen:
            return
        admin = os.name == "nt" and any(i["where"] != "Utente" for i in chosen)
        if admin and not messagebox.askyesno(
                tr("Avvio"), tr("Alcune voci valgono per tutto il computer: Windows potrebbe "
                                "chiedere il permesso di amministratore. Continuare?")):
            return
        self.tool_title.config(text=tr("Un momento..."))
        self.tool_busy = True

        def work():
            self.change_startup(chosen, enabled)
            self.q.put(("tool_reload", "startup", True))
        threading.Thread(target=work, daemon=True).start()

    def change_startup(self, items, enabled):
        """Attiva o disattiva voci di avvio (fuori dalla finestra: puo' chiedere l'amministratore)."""
        for item in items:
            try:
                done = (enable_startup if enabled else disable_startup)(item)
                if done and enabled:
                    self.guard.remember("attivita" if item["kind"] == "task" else "sistema", item)
            except Exception as e:
                debug(f"avvio {item['name']}: {e!r}")
                done = False
            what = "riattivato" if enabled else "disattivato"
            debug(f"[avvio] {item['name']}: {what if done else 'operazione non riuscita'}")
            if not done:
                self.q.put(("notify", f"Non sono riuscito a {'riattivare' if enabled else 'disattivare'} "
                                      f"{item['name']}."))
            elif not enabled:
                self.q.put(("notify", f"{item['name']} non partira' piu' con Windows." if os.name == "nt" else
                                      f"{item['name']} non si avviera' piu' da solo."))

    def scan_tool_selection(self):
        paths = [self.tool_tree.item(i, "values")[3] for i in self.tool_tree.selection()]
        paths = [p for p in paths if os.path.isfile(p)]
        if paths:
            self.nb.select(self.scan_tab)
            self.start_scan(False, targets=paths, kind="Strumenti")

    def kill_selected(self):
        sel = self.tool_tree.selection()
        if not sel or not messagebox.askyesno(tr("Termina"), tr(f"Chiudere {len(sel)} programmi? I dati non salvati "
                                                              "andranno persi.")):
            return
        for iid in sel:
            pid = int(self.tool_tree.item(iid, "values")[1])
            if pid == os.getpid():
                continue
            try:
                os.kill(pid, signal.SIGTERM)
                self.tool_tree.delete(iid)
            except OSError as e:
                messagebox.showerror(tr("Termina"), tr(f"Non riesco a chiuderlo: {e}"))

    def clean_temp(self):
        if not messagebox.askyesno(tr("Pulizia"), tr(f"Eliminare {len(self.tool_rows):,} file temporanei?")):
            return
        done = freed = 0
        for path, size in self.tool_rows:
            try:
                os.remove(path)
                done, freed = done + 1, freed + size
            except OSError:
                pass  # in uso: si lascia
        self.tool_tree.delete(*self.tool_tree.get_children())
        for w in self.tool_actions.winfo_children():
            w.destroy()
        self.tool_title.config(text=tr(f"Eliminati {done:,} file, liberati {fmt_size(freed)}."))

    # ---- finestra, comandi esterni, scansione programmata
    def show_window(self):
        self.hidden = False
        self.deiconify()
        self.lift()
        self.focus_force()

    def serve(self, server):
        while True:
            try:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(5)
                    data = b""
                    while len(data) < 65536:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                msg = data.decode("utf-8", errors="replace")
                if msg.startswith("scan:"):
                    self.q.put(("cmd", "scan", msg[5:]))
                elif msg == "quit":
                    if os.name == "nt" and self.cfg.get("auto_defense", True):  # il Setup chiude da amministratore
                        debug("[autodifesa] richiesta di chiusura da un altro programma: ignorata")
                    else:
                        self.q.put(("cmd", "quit", None))
                elif msg == "show":
                    self.q.put(("cmd", "show", None))
            except OSError as e:
                if self.server is None:  # chiuso apposta, per il riavvio
                    return
                debug(f"comandi: {e}")
                time.sleep(1)

    def handle_cmd(self, name, arg):
        if name == "tool":
            self.open_tool(arg)
            return
        if name == "quit":
            self.quit_app()
            return
        if name == "stop":
            if str(self.btn_stop["state"]) == "normal":
                self.stop_scan()
            return
        if name == "scan":
            if not os.path.exists(arg):
                return
            self.targets.append(arg)
            if len(self.targets) == 1:
                self.after(1200, self.run_targets)  # piu' file selezionati arrivano uno alla volta
        self.show_window()
        if name == "show":  # riaperto dall'icona o dal collegamento
            if self.tray_shown[0] != "verde":
                self.nb.select(0)  # la Home spiega perche' l'icona ha cambiato colore
            if self.guard_held:
                self.guard_window()
            self.check_program(PROGRAM_CHECK_GAP)
            self.after_program_check(self.auto_update, limit=60000)
            self.after_program_check(self.preload_engine)
        if name == "quick":
            self.go_scan(True)

    def run_targets(self):
        if not self.targets:
            return
        if self.worker and self.worker.is_alive():
            self.after(2000, self.run_targets)
            return
        targets, self.targets = self.targets, []
        self.show_window()
        self.nb.select(self.scan_tab)
        self.path_var.set(targets[0])
        self.start_scan(False, targets=targets, kind="Tasto destro")

    def change_language(self, code):
        """Salva la lingua scelta e riavvia il programma, che la usa subito."""
        if code == LANG:
            return
        if ((self.worker and self.worker.is_alive()) or self.targets or self.usb_waiting or self._arrival_busy
                or self._reporting or self._sending or not self.arrivals.empty()):
            self.lang_box.set(dict(LANGUAGES)[LANG])
            messagebox.showinfo(tr("Lingua"), tr("Aspetta che finisca l'operazione in corso, poi cambia lingua."))
            return
        self.cfg["language"] = code
        save_config(self.cfg)
        remember_for_setup(code)
        debug(f"[lingua] cambio in {code}: mi riavvio")
        self.quit_app(restart=True, extra=["--strumenti"])

    def quit_app(self, restart=False, extra=()):
        debug("--- CHIUSURA del programma ---")
        self.quitting = True
        self.guardian_dismiss()  # chiusura voluta: il guardiano non deve riaprire
        if self.guard_held:
            debug(f"[guardia documenti] restano in pausa: {', '.join(self.guard_held.values())}")
        self.stop_event_watch.set()
        self.stop_event.set()
        for proc in (self.clam_proc, self.fresh_proc):
            Engine.end_process(proc)
        if self.engine:
            self.engine.stop()
        self.auto_engine.stop()
        self.second.stop()
        self.third.stop()
        if restart:
            self.release_instance()
            try:
                # ridotta a icona o chiusa vicino all'orologio: resta li', non ricompare sopra il resto
                child = start_again((["--tray"] if self.hidden or self.state() == "iconic" else []) + list(extra))
                if os.name == "nt":  # la finestra nuova puo' venire davanti
                    import ctypes
                    ctypes.windll.user32.AllowSetForegroundWindow(child.pid)
            except Exception as e:
                debug(f"riavvio non riuscito: {e!r}")
        if self.tray:
            self.tray.stop()
        self.destroy()

    # ---- interfaccia
    def build_ui(self):
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.nb = nb

        # ---------- Scansione
        scan = ttk.Frame(nb)
        nb.add(scan, text=tr("Scansione"))
        self.scan_tab = scan
        top = ttk.Frame(scan)
        top.pack(fill="x", pady=6)
        self.path_var = tk.StringVar(value=DEFAULT_SCAN_PATH)
        ttk.Entry(top, textvariable=self.path_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(top, text=tr("Sfoglia..."), command=self.browse).pack(side="left")
        self.btn_path = ttk.Button(top, text=tr("Scansiona questo percorso"), command=self.path_scan)
        self.btn_path.pack(side="left", padx=(6, 0))

        btns = ttk.Frame(scan)
        btns.pack(fill="x", pady=6)
        self.btn_quick = ttk.Button(btns, text=tr("Scansione rapida"), command=lambda: self.start_scan(True))
        self.btn_quick.pack(side="left", padx=2)
        full = (f"Scansione completa (disco {DEFAULT_SCAN_PATH[:2]})" if os.name == "nt" else
                "Scansione completa (tutto il computer)")
        self.btn_scan = ttk.Button(btns, text=tr(full), command=self.full_scan)
        self.btn_scan.pack(side="left", padx=2)
        self.btn_stop = ttk.Button(btns, text=tr("Ferma"), command=self.stop_scan, state="disabled")
        self.btn_stop.pack(side="left", padx=2)
        qrow = ttk.Frame(scan)
        qrow.pack(fill="x", pady=(0, 6))
        self.btn_quar = ttk.Button(qrow, text=tr("Quarantena (0)"), command=self.open_quarantine)
        self.btn_quar.pack(side="left", padx=2)
        self.btn_susp = ttk.Button(qrow, text=tr("File sospetti (0)"), command=self.open_suspects)
        self.btn_susp.pack(side="left", padx=2)
        ttk.Button(qrow, text=tr("Segna come sicuro"), command=self.mark_safe).pack(side="left", padx=2)
        ttk.Button(qrow, text=tr("Sposta in quarantena i selezionati"), command=self.quarantine).pack(side="left",
                                                                                                     padx=2)

        about = ("La scansione rapida controlla Download, Desktop, cartelle temporanee, AppData, avvio automatico "
                 "e programmi in esecuzione." if os.name == "nt" else
                 "La scansione rapida controlla Download, Desktop, cartelle temporanee, avvio automatico e programmi "
                 "in esecuzione.")
        ttk.Label(scan, foreground="gray", wraplength=1000, text=tr(about)).pack(anchor="w")

        pbf = ttk.Frame(scan)
        pbf.pack(fill="x", pady=(8, 0))
        self.sbar = ttk.Progressbar(pbf, orient="horizontal", mode="determinate", maximum=100)
        self.sbar.pack(side="left", fill="x", expand=True)
        self.spct = ttk.Label(pbf, text="0%", width=5, anchor="e", font=(UI_FONT, 13, "bold"))
        self.spct.pack(side="left", padx=(8, 0))
        self.progress = ttk.Label(scan, text=tr("Pronto."))
        self.progress.pack(anchor="w", pady=(2, 4))

        cols = ("fonte", "file", "dettaglio", "stato")
        self.tree = ttk.Treeview(scan, columns=cols, show="headings", height=9, selectmode="extended")
        for c, w in zip(cols, (140, 400, 230, 230)):
            self.tree.heading(c, text=tr(c.capitalize()))
            self.tree.column(c, width=w, anchor="w")
        fit_headings(self, self.tree)
        self.tree.pack(fill="x", pady=4)

        self.log_box = ScrolledText(scan, height=14, state="disabled")
        self.log_box.pack(fill="both", expand=True, pady=4)

        # ---------- Aggiornamenti
        upd = ttk.Frame(nb)
        nb.add(upd, text=tr("Aggiornamenti"))
        self.upd_tab = upd
        self.status_lbl = ttk.Label(upd, justify="left")
        self.status_lbl.pack(anchor="w", pady=10, padx=6)

        row = ttk.Frame(upd)
        row.pack(fill="x", padx=6, pady=8)
        ttk.Button(row, text=tr("Aggiorna"), command=self.manual_update).pack(side="left", padx=2)
        ttk.Button(row, text=tr("Annulla"), command=self.stop_scan).pack(side="left", padx=8)

        prog = ttk.LabelFrame(upd, text=tr("Avanzamento"))
        prog.pack(fill="x", padx=6, pady=6)
        self.pbar = ttk.Progressbar(prog, orient="horizontal", mode="determinate", maximum=100)
        self.pbar.pack(fill="x", padx=8, pady=(10, 4))
        self.pct_lbl = ttk.Label(prog, text="0%", font=(UI_FONT, 16, "bold"))
        self.pct_lbl.pack(pady=2)
        self.detail_lbl = ttk.Label(prog, text=tr("Nessun aggiornamento in corso."), justify="center",
                                    wraplength=900)
        self.detail_lbl.pack(pady=(0, 10))

        self.upd_log = ScrolledText(upd, height=10, state="disabled")
        self.upd_log.pack(fill="both", expand=True, padx=6, pady=4)

    def build_info(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text=tr("Info"))
        footer = ttk.Frame(f)
        footer.pack(side="bottom", fill="x")
        ttk.Separator(footer, orient="horizontal").pack(fill="x", pady=(6, 4))
        ttk.Label(footer, text=f"Mio Antivirus v{APP_VERSION}   -   {tr('Creatore del programma')}: CyberLexxio",
                  font=(UI_FONT, 10, "bold")).pack(pady=4)
        row = ttk.Frame(footer)
        row.pack(pady=(0, 6))
        ttk.Button(row, text=tr("Invia segnalazione"), command=self.open_send_window).pack(side="left", padx=4)
        ttk.Button(row, text=tr("Apri il registro"), command=self.open_report).pack(side="left", padx=4)
        if os.name != "nt":  # qui l'icona in alto puo' non vedersi: da qui si chiude davvero
            ttk.Button(row, text=tr("Esci"), command=self.quit_app).pack(side="left", padx=4)
        sb = ttk.Scrollbar(f, orient="vertical")
        box = tk.Text(f, wrap="word", relief="flat", padx=12, pady=8, font=(UI_FONT, 10),
                      cursor="arrow", yscrollcommand=sb.set)
        sb.config(command=box.yview)
        sb.pack(side="right", fill="y")
        box.pack(fill="both", expand=True)
        box.tag_configure("h", font=(UI_FONT, 12, "bold"), spacing1=12, spacing3=4)
        box.tag_configure("b", lmargin1=16, lmargin2=30, spacing3=2)
        box.tag_configure("p", spacing3=4)
        for title, paras in info_sections():
            box.insert("end", tr(title) + "\n", "h")
            for para in paras:
                if para.startswith("- "):
                    box.insert("end", "\u2022 " + tr(para[2:]) + "\n", "b")
                else:
                    box.insert("end", tr(para) + "\n", "p")
        box.config(state="disabled")

    # ---- segnalazioni al creatore del programma
    def open_send_window(self):
        win = getattr(self, "send_win", None)
        if win is not None and win.winfo_exists():
            if not getattr(win, "sent", False):
                win.lift()
                return
            win.destroy()  # stava solo per chiudersi: ne apro una nuova
        self.send_log = report_log()  # quello che si vede e' quello che parte
        win = tk.Toplevel(self)
        win.configure(bg=ttk.Style(self).lookup(".", "background"))
        win.title(tr("Invia segnalazione"))
        win.geometry("900x620")
        win.minsize(900, 460)
        self.send_win = win
        ttk.Label(win, wraplength=870, text=tr("Cosa non va? Scrivi cosa stavi facendo e cosa è successo.")).pack(
            anchor="w", padx=10, pady=(10, 4))
        self.send_problem = tk.Text(win, height=5, wrap="word", font=(UI_FONT, 10), relief="solid",
                                    borderwidth=1, undo=True)
        self.send_problem.pack(fill="x", padx=10)
        ttk.Label(win, wraplength=870,
                  text=tr("Insieme al tuo messaggio, al creatore del programma arrivano il registro e i dati del "
                          "computer qui sotto, tramite un servizio online. Non parte nessun file, ma ci sono nomi di "
                          "file e di programmi: dagli un'occhiata.")).pack(anchor="w", padx=10, pady=(10, 4))
        row = ttk.Frame(win)
        row.pack(side="bottom", fill="x", padx=10, pady=10)
        self.send_status = ttk.Label(win, wraplength=870, text="")
        self.send_status.pack(side="bottom", anchor="w", padx=10, pady=(6, 0))
        box = ScrolledText(win, height=8, wrap="word", font=(MONO_FONT, 9))
        box.pack(fill="both", expand=True, padx=10)
        box.insert("end", self.send_log)
        box.config(state="disabled")
        self.send_button = ttk.Button(row, text=tr("Invia"), command=self.send_now)
        self.send_button.pack(side="left")
        ttk.Button(row, text=tr("Copia"), command=self.send_copy).pack(side="left", padx=8)
        ttk.Button(row, text=tr("Chiudi"), command=win.destroy).pack(side="right")
        self.send_problem.focus_set()

    def send_now(self):
        if self._sending:
            self.send_status.config(text=tr("Invio in corso..."))
            return
        if time.time() - self._sent_at < 60:
            self.send_status.config(text=tr("Hai appena inviato una segnalazione: aspetta un minuto."))
            return
        problem = self.send_problem.get("1.0", "end").strip()
        if not problem and not messagebox.askyesno(
                tr("Invia segnalazione"), tr("Non hai scritto cosa non va. Inviare solo il registro?"),
                parent=self.send_win):
            return
        self._sending = True
        self.send_button.config(state="disabled")
        self.send_status.config(text=tr("Invio in corso..."))
        threading.Thread(target=self.send_worker, args=(report_message(problem, self.send_log),),
                         daemon=True).start()

    def send_worker(self, message):
        try:
            send_report(message)
        except ReportError as e:
            debug(f"[segnalazione] non inviata: {e} ({e.__cause__!r})")
            self.q.put(("segnalazione", str(e)))
        else:
            debug("[segnalazione] inviata")
            self.q.put(("segnalazione", ""))

    def send_done(self, error):
        self._sending = False
        if not error:
            self._sent_at = time.time()
        win = getattr(self, "send_win", None)
        if win is None or not win.winfo_exists():  # finestra chiusa mentre partiva
            self.notify(f"Segnalazione non inviata: {error}." if error else "Segnalazione inviata.")
            return
        self.send_button.config(state="normal" if error else "disabled")
        self.send_status.config(text=tr(f"Non inviata: {error}. Riprova più tardi, oppure premi Copia."
                                        if error else "Segnalazione inviata, grazie!"))
        if not error:
            self.thank_and_close(win)

    def thank_and_close(self, win):
        """Il grazie ben in vista, con il conto alla rovescia, al posto del modulo."""
        win.sent = True
        cover = ttk.Frame(win)
        cover.place(x=0, y=0, relwidth=1, relheight=1)
        box = ttk.Frame(cover)
        box.place(relx=0.5, rely=0.45, anchor="center")
        ttk.Label(box, text=tr("\u2714  Segnalazione inviata, grazie!"), font=(UI_FONT, 20, "bold")).pack()
        left = ttk.Label(box, font=(UI_FONT, 11))
        left.pack(pady=(12, 16))
        ttk.Button(box, text=tr("Chiudi ora"), command=win.destroy).pack()
        self.count_down(win, left, REPORT_CLOSE_SECONDS)

    def count_down(self, win, label, seconds):
        if not win.winfo_exists():
            return  # chiusa prima a mano
        if seconds <= 0:
            win.destroy()
            return
        label.config(text=tr("Questa finestra si chiude tra 1 secondo.") if seconds == 1 else
                     tr(f"Questa finestra si chiude tra {seconds} secondi."))
        self.after(1000, self.count_down, win, label, seconds - 1)

    def send_copy(self):
        self.clipboard_clear()
        self.clipboard_append(report_message(self.send_problem.get("1.0", "end").strip(), self.send_log))
        self.send_status.config(text=tr("Copiato: puoi incollarlo in un messaggio con Ctrl+V."))

    def open_report(self):
        path = APP_DIR / "registro_assistenza.txt"
        try:
            path.write_text(support_report(), encoding="utf-8-sig")
            open_path(path)
        except OSError as e:
            messagebox.showerror(tr("Registro"), str(e))

    # ---- utilita'
    def browse(self):
        d = filedialog.askdirectory(initialdir=self.path_var.get())
        if d:
            self.path_var.set(clean_path(d))

    def log(self, text):
        """Registro della scheda Scansione."""
        if not text.startswith("Controllato"):
            debug(f"[scansione] {text}")
        self.q.put(("log", text, "scan"))

    def append_log(self, box, lines):
        """Aggiunge righe al registro tutte insieme e tiene solo le ultime 2000: la finestra resta fluida."""
        if LANG != "it":
            lines = [tr(line) for line in lines[-2000:]]
        box.config(state="normal")
        box.insert("end", "\n".join(lines) + "\n")
        total = int(box.index("end-1c").split(".")[0])
        if total > 2500:
            box.delete("1.0", f"{total - 2000}.0")
        box.see("end")
        box.config(state="disabled")

    def ulog(self, text):
        """Registro della scheda Aggiornamenti."""
        debug(f"[aggiornamento] {text}")
        self.q.put(("log", text, "upd"))

    def pbar_set(self, value, text):
        self.q.put(("pbar", value, text))

    def persist_choices(self):
        save_config(self.cfg)

    def active_feeds(self):
        return FEEDS + custom_feeds(self.cfg) + local_feeds()

    def refresh_status(self):
        clam = find_clam_tool("clamscan")
        ids = {f["id"] for f in self.active_feeds()}
        known = sum(n for i, n in self.cfg.get("feed_counts", {}).items() if i in ids)
        second = (("non disponibile a 32 bit" if IS_32 else "non installato (rilancia l'installazione)")
                  if not self.second.installed() else
                  "pronto" if rules_current() else "arriva con il prossimo aggiornamento")
        engine = "pronto" if clam else "non trovato (rilancia l'installazione)"
        lines = [tr(f"Motore antivirus: {engine}"),
                 tr(f"Secondo motore: {second}"),
                 tr(f"Terzo motore: {'pronto' if self.third.available() else 'arriva con il prossimo aggiornamento'}"),
                 tr(f"Programma: versione {APP_VERSION}")
                 + (tr(" - si aggiorna da solo") if UPDATE_CONF.exists() else ""),
                 tr(f"Ultimo aggiornamento del motore: {self.cfg['last_freshclam']}"),
                 tr(f"Minacce note: {known:,}")]
        excluded = exclusion_state()
        if exclusion_needed(excluded):
            lines.append(tr("Doppio controllo di Windows sui file letti dal motore: "
                            + ("tolto" if excluded == "si" else
                               "ancora attivo (l'installazione non è riuscita a toglierlo)")))
        self.status_lbl.config(text="\n".join(lines))

    def preload_engine(self):
        if self.engine and not self.light and not self.hidden:
            threading.Thread(target=self.engine.start, daemon=True).start()

    def startup_tasks(self):
        if os.name == "nt" and self.cfg.get("desktop_clean") and restore_desktop_link():  # solo dopo la 12.1
            del self.cfg["desktop_clean"]  # una volta sola: se poi lo togli tu, non torna
            try:
                save_config(self.cfg)
            except OSError as e:
                debug(f"impostazioni: {e}")
        if os.name != "nt" and not MAC:
            try:
                link_system_signatures()
            except OSError as e:
                debug(f"firme del sistema: {e!r}")
        canary_remove()
        (APP_DIR / "programmi_da_verificare.json").unlink(missing_ok=True)  # coda del registro online (11.7)
        shutil.rmtree(APP_DIR / "segnalazioni", ignore_errors=True)  # copie lasciate da versioni precedenti
        try:
            self.retry_saved()  # file che l'ultima volta erano bloccati
        except Exception as e:
            debug(f"riprova: {e!r}")
        try:
            files = own_engine_files()
            if protect_own_engine(files) and self.engine:
                self.engine.reload()
            if forget_own_engine_alerts(files):
                self.q.put(("quarcount",))
        except Exception as e:
            debug(f"secondo motore tra i file sicuri: {e!r}")

    def rules_missing(self):
        return (self.second.installed() and not rules_current()) or self.third_due()

    def third_due(self):
        """Il terzo motore manca ancora (e non ci ho appena provato)."""
        return (bool(AI_SHA256) and not self.third.available() and (os.name == "nt" or self.third.installed())
                and is_stale(self.cfg.get("ai_try"), UPDATE_HOURS))

    def auto_update(self):
        """All'apertura aggiorna da solo se l'ultimo aggiornamento ha piu' di sei ore."""
        if self.worker and self.worker.is_alive():
            return
        times = [self.cfg["feed_updated"].get(f["id"]) for f in FEEDS]
        engine_due = is_stale(self.cfg["last_freshclam"], UPDATE_HOURS) and not fresh_paused(self.cfg)
        if self.rules_missing() or engine_due or all(is_stale(t, UPDATE_HOURS) for t in times):
            self.ulog("Aggiornamento automatico in corso...")
            self.run_bg(self.task_update_all)

    def on_close(self):
        if not self.tray and not MAC:
            self.quit_app()
            return
        self.withdraw()
        self.hidden = True
        self._ran_scan = False  # i risultati li hai visti: un riavvio non ti toglie piu' nulla
        if self.engine and not (self.worker and self.worker.is_alive()):
            threading.Thread(target=self.engine.stop, daemon=True).start()  # libera la memoria
            threading.Thread(target=self.second.stop, daemon=True).start()
            threading.Thread(target=self.third.stop, daemon=True).start()
            self.index = None
        if not self.cfg["tray_hint"]:
            self.cfg["tray_hint"] = True
            save_config(self.cfg)
            if os.name != "nt":
                self.notify("La protezione resta attiva. Per riaprire la finestra apri di nuovo Mio Antivirus.")
                return
            try:
                self.tray.notify(tr("La protezione resta attiva. Per chiudere: tasto destro sull'icona, Esci."),
                                 "Mio Antivirus")
            except Exception:
                pass

    def run_bg(self, fn, *args):
        if self.worker and self.worker.is_alive():
            messagebox.showwarning(tr("Occupato"), tr("C'e' gia' un'operazione in corso."))
            return
        self.persist_choices()
        self.stop_event.clear()

        def wrapper():
            try:
                fn(*args)
            except Exception as e:
                self.ulog(f"Errore: {e}")
            finally:
                self.q.put(("done",))
        self.worker = threading.Thread(target=wrapper, daemon=True)
        self.worker_kind = "aggiornamento"
        self.worker.start()
        self.paint_home()

    # ---- coda messaggi dal thread
    def poll_queue(self):
        self.after(100, self.poll_queue)  # subito: un errore in un messaggio non deve fermare gli altri
        logs = {"scan": [], "upd": []}
        try:
            for _ in range(3000):  # al massimo 3000 messaggi per giro: la finestra non si blocca
                msg = self.q.get_nowait()
                try:
                    self.handle_message(msg, logs)
                except Exception as e:
                    debug(f"messaggio {msg[0]}: {e!r}")
        except queue.Empty:
            pass
        for target, lines in logs.items():
            if lines:
                self.append_log(self.upd_log if target == "upd" else self.log_box, lines)

    def row_values(self, item):
        """La riga dei risultati in italiano (quella a schermo puo' essere tradotta)."""
        return self.result_rows.get(item) or self.tree.item(item, "values")

    def set_row_status(self, item, status):
        self.tree.set(item, "stato", tr(status))
        if item in self.result_rows:
            self.result_rows[item] = self.result_rows[item][:3] + (status,)

    def handle_message(self, msg, logs):
        kind = msg[0]
        if kind == "log":
            logs[msg[2]].append(msg[1])
        elif kind == "segnalazione":
            self.send_done(msg[1])
        elif kind == "versione":  # finito il controllo del programma
            self._checking = False
            self.plan_restart()
            self.continue_update()
        elif kind == "result":
            source, path, detail, status = row = tuple(str(value) for value in msg[1:])
            item = self.tree.insert("", "end", values=(tr(source), path, tr(detail), tr(status)))
            self.result_rows[item] = row
        elif kind == "progress":
            self.progress.config(text=tr(msg[1]))
        elif kind == "quarcount":
            self.refresh_quar_count()
        elif kind == "guard":  # la guardia ha messo in pausa qualcosa
            self.guard_window()
            if self.guard_held:
                self.notify(f"Guardia documenti: ho messo in pausa {os.path.basename(list(self.guard_held.values())[-1])}.")
        elif kind == "notify":
            self.after(10, self.notify, msg[1])
        elif kind == "usb":
            self.after(10, self.usb_prompt, msg[1])
        elif kind == "checked":
            name, sep, outcome = msg[1].rpartition(", ")
            checked = name + sep + tr(outcome) if sep else tr(msg[1])
            self.last_auto = f"{checked} ({tr('ore')} {time.strftime('%H:%M')})"
        elif kind == "history":
            self.refresh_history()
        elif kind == "startup":
            self.after(10, self.startup_alert, msg[1])
        elif kind == "extension":
            self.after(10, self.extension_alert, *msg[1])
        elif kind == "tool_reload":
            if msg[2]:  # l'avevo segnato occupato io
                self.tool_busy = False
            # ricarico l'elenco solo se lo stai guardando: non ti riporto su quella scheda
            if self.tool_name == msg[1] and not self.tool_busy and self.nb.select() == str(self.tools_tab):
                self.open_tool(msg[1])
        elif kind == "sbar":
            value, text = msg[1], msg[2]
            if value is None:
                if not self.scan_indet:
                    self.sbar.config(mode="indeterminate")
                    self.sbar.start(12)
                    self.scan_indet = True
                self.spct.config(text="...")
            else:
                if self.scan_indet:
                    self.sbar.stop()
                    self.sbar.config(mode="determinate")
                    self.scan_indet = False
                self.sbar["value"] = value
                self.spct.config(text=f"{int(value)}%")
            self.progress.config(text=tr(text))
        elif kind == "setstatus":
            for item in self.tree.get_children():
                if self.row_values(item)[1] == str(msg[1]):
                    self.set_row_status(item, msg[2])
        elif kind == "cmd":
            self.after(10, self.handle_cmd, msg[1], msg[2])
        elif kind == "tool":
            self.tool_show(msg[1], msg[2])
        elif kind == "sdetail":
            self.progress.config(text=tr(msg[1]))
        elif kind == "pbar":
            value, text = msg[1], msg[2]
            if value is None:
                if not self.indeterminate:
                    self.pbar.config(mode="indeterminate")
                    self.pbar.start(12)
                    self.indeterminate = True
                self.pct_lbl.config(text="...")
            else:
                if self.indeterminate:
                    self.pbar.stop()
                    self.pbar.config(mode="determinate")
                    self.indeterminate = False
                self.pbar["value"] = value
                self.pct_lbl.config(text=f"{int(value)}%")
            self.detail_lbl.config(text=tr(text))
        elif kind == "done":
            if self.indeterminate:  # a lavoro finito nessuna barra resta in movimento
                self.pbar.stop()
                self.pbar.config(mode="determinate")
                self.indeterminate = False
                self.pct_lbl.config(text="")
            if self.scan_indet:
                self.sbar.stop()
                self.sbar.config(mode="determinate")
                self.scan_indet = False
            self.btn_scan.config(state="normal")
            self.btn_quick.config(state="normal")
            self.btn_path.config(state="normal")
            self.btn_stop.config(state="disabled")
            self.refresh_status()
            self.refresh_history()
            if self.hidden:  # nessuno sta guardando i risultati (restano nella Cronologia)
                self._ran_scan = False
            self.paint_home()

    # ---- aggiornamenti
    # Per chi guarda e' uno scaricamento solo: una barra da 0 a 100, senza passi ne' numero di elenchi. I
    # particolari restano nel file di assistenza.
    _upd_span, _upd_done, _upd_t0 = (0, 100), 0.0, 0.0

    def upd_progress(self, part):
        """part e' la parte fatta (da 0 a 1) del pezzo di aggiornamento in corso."""
        start, width = self._upd_span
        done = self._upd_done = max(self._upd_done, start + width * min(1.0, max(0.0, part)))
        spent = time.time() - self._upd_t0
        if 5 <= done < 90 and spent >= 5:
            self.pbar_set(done, f"Aggiornamento in corso - tempo rimasto circa {fmt_time(spent / done * (100 - done))}")
        else:
            self.pbar_set(done, "Aggiornamento in corso...")

    def together(self, jobs):
        """Esegue piu' scaricamenti insieme e li consegna man mano che finiscono: (chiave, risultato, errore).
        Se premi Ferma smette di aspettarli."""
        todo, ready, cancel = queue.Queue(), queue.Queue(), threading.Event()
        for job in jobs:
            todo.put(job)

        def work():
            while not (cancel.is_set() or self.stop_event.is_set()):
                try:
                    key, fn = todo.get_nowait()
                except queue.Empty:
                    return
                try:
                    ready.put((key, fn(), None))
                except Exception as e:
                    ready.put((key, None, e))
        for _ in range(min(DOWNLOADS, len(jobs))):
            threading.Thread(target=work, daemon=True).start()
        try:
            for _ in jobs:
                while ready.empty():
                    if self.stop_event.wait(0.1):
                        return
                yield ready.get()
        finally:
            cancel.set()

    def system_signatures(self):
        """Linux: le firme le scarica il servizio del sistema; qui si collegano e si guarda quanto sono fresche."""
        try:
            newest = link_system_signatures()
        except OSError as e:
            debug(f"firme del sistema: {e!r}")
            newest = 0
        if not newest:
            self.ulog("Le firme del motore non ci sono ancora: le sta scaricando il sistema, riprova tra poco.")
            return
        running = "active" in output_of(["systemctl", "is-active", "clamav-freshclam", "freshclam"],
                                        timeout=20).split()
        age = time.time() - newest
        when = time.time() if running and age < 72 * 3600 else newest
        self.cfg["last_freshclam"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(when))
        save_config(self.cfg)
        self._upd["motore"] = age < 72 * 3600
        debug(f"[aggiornamento] firme del sistema: servizio {'attivo' if running else 'NON attivo'}, "
              f"le piu' nuove hanno {age / 3600:.0f} ore")

    def task_freshclam(self):
        if os.name != "nt" and not MAC:
            self.system_signatures()
            return
        fresh = find_clam_tool("freshclam")
        if not fresh:
            self.ulog("Motore antivirus non trovato: rilancia l'installazione.")
            return
        debug("[aggiornamento] aggiorno il motore antivirus")
        try:
            own = [f"--config-file={mac_fresh_conf()}"] if MAC else []
            proc = subprocess.Popen([fresh, *own, "--show-progress"], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
        except Exception as e:
            debug(f"avvio aggiornamento motore: {e}")
            self.ulog("Impossibile avviare l'aggiornamento del motore.")
            return
        self.fresh_proc = proc
        state = {"db": "main", "fatto": 0.0, "pausa": None}
        buf = b""
        while True:
            ch = proc.stdout.read(1)
            if not ch:
                break
            if self.stop_event.is_set():
                proc.terminate()
                self.ulog("Aggiornamento interrotto.")
                return
            if ch in (b"\r", b"\n"):
                line = buf.decode("utf-8", errors="replace").strip()
                buf = b""
                if line:
                    self.handle_fresh_line(line, state)
            else:
                buf += ch
        proc.wait()
        if self.stop_event.is_set():
            self.ulog("Aggiornamento interrotto.")
            return
        if state["pausa"] is not None:
            self.fresh_blocked(state["pausa"])
        elif proc.returncode == 0:
            self.cfg["fresh_pause"] = 0
            self.cfg["last_freshclam"] = time.strftime("%Y-%m-%d %H:%M")
            save_config(self.cfg)
            self._upd["motore"] = True
            debug("[aggiornamento] motore antivirus aggiornato")
        else:
            self.ulog("Aggiornamento del motore non riuscito: controlla la connessione a internet. "
                      "Se continua, rilancia l'installazione.")

    def handle_fresh_line(self, line, state):
        line = re.sub(r"\x1b\[[\d;?]*[A-Za-z]", "", line).strip()
        if "ETA:" not in line and not line.startswith(("Time:", "[")):
            debug(line)  # il testo originale va solo nel file di assistenza
        # il server puo' mettere in pausa i download di questo computer, e il motore in quel caso
        # puo' uscire senza errori anche se non ha scaricato niente
        pause = re.search(r"cool-down until after:\s*(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)", line)
        if pause:
            state["pausa"] = tuple(map(int, pause.groups()))  # anno, mese, giorno, ora, minuti, secondi
        elif state.get("pausa") is None and re.search(r"error code (429|403)", line):
            state["pausa"] = ()
        # il motore scarica piu' file uno dopo l'altro: nella barra contano tutti insieme
        name = re.match(r"(daily|main|bytecode) database available for ", line)
        if name:
            state["db"] = name[1]
        end = re.match(r"(daily|main|bytecode)(?:\.c[vl]d)? (?:updated|database is up.to.date)", line)
        if end:
            state["fatto"] = min(1.0, state["fatto"] + FRESH_WEIGHT[end[1]])
            self.upd_progress(state["fatto"])
        size = re.search(r"([\d.]+)\s*(B|KiB|MiB|GiB)\s*/\s*([\d.]+)\s*(B|KiB|MiB|GiB)$", line)
        percent = re.search(r"(\d{1,3})\s*%", line)
        part = None
        if size:
            got, total = float(size[1]) * SIZE_UNIT[size[2]], float(size[3]) * SIZE_UNIT[size[4]]
            if total >= 5 * SIZE_UNIT["MiB"]:  # gli aggiornamenti piccoli non spostano la barra
                part = min(1.0, got / total)
        elif percent:
            part = min(100, int(percent[1])) / 100
        if part is not None:
            self.upd_progress(state["fatto"] + FRESH_WEIGHT[state["db"]] * part)

    def fresh_blocked(self, date_parts):
        """Il server delle firme ha rifiutato i download: niente "aggiornato", si riprova dopo la pausa."""
        try:
            until = time.mktime((*date_parts, 0, 0, -1)) + 60
        except (TypeError, ValueError, OverflowError):
            until = time.time() + 4 * 3600  # non ha detto fino a quando
        until = min(until, time.time() + 48 * 3600)
        self.cfg["fresh_pause"] = int(until)
        save_config(self.cfg)
        when = time.strftime("%H:%M del %d/%m", time.localtime(until))
        self._upd["pausa"] = when
        self.ulog(f"Firme del motore NON aggiornate: il server ha messo in pausa i download fino alle {when}. "
                  + ("Per ora restano quelle già scaricate" if engine_has_signatures() else
                     "Non ci sono ancora: intanto il controllo usa le altre definizioni")
                  + "; riprovo da solo dopo.")

    def task_signatures(self):
        db_dir = engine_db_dir()
        if not db_dir:
            debug("[aggiornamento] cartella del motore non trovata: salto le firme aggiuntive")
            return
        jobs = [((name, url), lambda name=name, url=url: fetch_changed(
            url, (db_dir / name).exists(), lambda *a: None, self.stop_event)) for name, url in SIG_FEEDS]
        ok = 0
        for i, ((name, url), got, error) in enumerate(self.together(jobs), 1):
            try:
                if error:
                    raise error
                data, version = got
                if data is None:
                    debug(f"[aggiornamento] firme {name}: già aggiornate")
                else:
                    count = install_signature(name, data, db_dir)  # una alla volta: prima la prova il motore
                    version_save(url, version)
                    debug(f"[aggiornamento] firme {name}: {count:,} installate")
                ok += 1
            except Exception as e:
                if self.stop_event.is_set():
                    return
                debug(f"firme {name}: {e!r}")
                self._upd["mancanti"] = True
            self.upd_progress(i / len(SIG_FEEDS))
        if not self.stop_event.is_set():
            self._upd["firme"] = f"{ok} su {len(SIG_FEEDS)}"

    def task_feeds(self):
        feeds = [f for f in self.active_feeds() if f.get("url")]
        ok = 0
        self._upd["totale"] = len(feeds)
        jobs = [(feed["id"], lambda feed=feed: update_feed(feed, None, lambda *a: None, self.stop_event))
                for feed in feeds]
        for i, (fid, n, error) in enumerate(self.together(jobs), 1):
            if error is None:
                self.cfg["feed_updated"][fid] = time.strftime("%Y-%m-%d %H:%M")
                if n is not None:
                    self.cfg.setdefault("feed_counts", {})[fid] = n
                    self._upd["elenchi_nuovi"] = True
                    debug(f"[aggiornamento] {fid}: {n:,} minacce note")
                save_config(self.cfg)
                ok += 1
                self._upd["ok"] = ok
            elif not self.stop_event.is_set():
                debug(f"{fid}: {error!r}")
                if isinstance(getattr(error, "reason", None), socket.gaierror):
                    self.ulog("Nessuna connessione a internet: restano le definizioni precedenti. Riprova più tardi.")
                    return
                self._upd["mancanti"] = True
            self.upd_progress(i / len(feeds))
        if self.stop_event.is_set():
            self.ulog("Aggiornamento interrotto.")

    def task_rules(self):
        """Regole del secondo motore: scaricate solo se nuove, preparate e provate in un processo a parte."""
        if IS_32 and not self.second.installed():
            return
        if not self.second.installed():
            self.ulog("Secondo motore non installato: rilancia l'installazione per aggiungerlo.")
            return

        def pcb(done, total, speed, eta):
            if total:
                self.upd_progress(0.8 * done / total)
        try:
            data, version = fetch_patient(RULES_URL, rules_current(), pcb, self.stop_event,
                                          lambda: debug("regole: la rete non risponde, riprovo"))
            if data is None:
                debug("[aggiornamento] regole del secondo motore: già aggiornate")
                self._upd["regole"] = "aggiornate"
                return
            self.upd_progress(0.85)
            r = subprocess.run(helper_command("--compila-regole", str(RULES_FILE)), input=data,
                               capture_output=True, timeout=600, creationflags=NO_WINDOW)
            if r.returncode != 0:
                raise RuntimeError(f"codice {r.returncode} {r.stderr.decode('utf-8', 'replace')[-400:]}")
            version_save(RULES_URL, version)
            self.second.stop()  # al prossimo controllo carica le regole nuove
            self.second.failures = 0
            count = int(r.stdout.split()[-1])
            self._upd["regole"] = f"{count:,}"
            debug(f"[aggiornamento] regole del secondo motore: {count:,} installate")
        except Exception as e:
            if self.stop_event.is_set():
                return
            debug(f"regole del secondo motore: {e!r} ({getattr(e, 'host', '-')})")
            self._upd["mancanti"] = True

    def task_third(self):
        """Componenti e modello del terzo motore: si scaricano una volta sola."""
        if not AI_SHA256 or (os.name != "nt" and not self.third.installed()):
            return

        def problem(text):
            self.ulog(f"Terzo motore: {text}")
        if self.third.installed() and ai_model_ready():
            return
        self.cfg["ai_try"] = time.strftime("%Y-%m-%d %H:%M")
        save_config(self.cfg)
        try:
            if not self.third.installed():
                debug("[aggiornamento] terzo motore: installo i componenti")
                if not (install_components() and self.third.installed()):
                    problem("componenti non installati, riprovo più avanti.")
                    return
            if self.stop_event.is_set():
                return
            if not ai_model_ready():
                def pcb(done, total, speed, eta):
                    if total:
                        self.upd_progress(done / total)
                data = fetch_patient(AI_URL, False, pcb, self.stop_event,
                                     lambda: debug("terzo motore: la rete non risponde, riprovo"))[0]
                if hashlib.sha256(data).hexdigest() != AI_SHA256:
                    problem("il file scaricato non è quello previsto: lo scarto.")
                    return
                write_atomic(AI_FILE, data)
            self.third.stop()
            self.third.failures = 0
            debug("[aggiornamento] terzo motore: pronto")
        except Exception as e:
            if self.stop_event.is_set():
                return
            debug(f"terzo motore: {e!r}")
            problem("non disponibile ora, riprovo più tardi.")

    def task_update_all(self):
        started = time.time()
        self._upd = dict(motore=False, ok=0, totale=0, firme="non scaricate", regole="non scaricate")
        try:
            self._update_all()
        finally:
            u = self._upd
            today, good = time.strftime("%Y-%m-%d"), bool(u["motore"] and u["ok"])

            # sono diventati frequenti: in cronologia resta, per ogni giorno, l'ultimo riuscito (e l'ultimo no)
            def same(e):
                return (e.get("kind") == "Aggiornamento" and str(e.get("date", "")).startswith(today)
                        and e.get("riuscito", True) == good)
            times = 1 + sum(e.get("volte", 1) for e in history_load() if same(e))
            history_add(dict(
                date=time.strftime("%Y-%m-%d %H:%M"), kind="Aggiornamento",
                target=(("definizioni aggiornate" if good else "definizioni non aggiornate")
                        + (" (server delle firme in pausa)" if u.get("pausa") else "")
                        + (" (interrotto)" if self.stop_event.is_set() else "")
                        + (f" - {times} volte oggi" if times > 1 else "")),
                files=0, threats=[], quarantined=0, seconds=int(time.time() - started),
                riuscito=good, volte=times), replace=same)
            if not self.stop_event.is_set() and u["ok"] and (u["motore"] or fresh_paused(self.cfg)):
                self.cfg["last_update"] = time.strftime("%Y-%m-%d %H:%M")
                save_config(self.cfg)
            self._update_summary(u, good)

    def _update_summary(self, u, good):
        """L'ultima parola alla barra: senza, resterebbe scritto "in corso"."""
        if self.stop_event.is_set():
            self.pbar_set(0, "Aggiornamento interrotto.")
            return
        complete = good and not (self.second.installed() and u["regole"] == "non scaricate")
        note = (f"\nFirme del motore in pausa fino alle {u['pausa']}" if u.get("pausa") else
                "" if u["motore"] else "\nMotore NON aggiornato")
        self.pbar_set(100, ("Aggiornamento completato." if complete else
                            "Aggiornamento finito, ma non tutto è stato scaricato: guarda il riquadro qui sotto.")
                      + note)

    def _update_all(self):
        before = database_state()
        self._upd_done, self._upd_t0, start = 0.0, time.time(), 0
        # ogni pezzo con i punti che occupa nella barra
        for task, width in ((self.task_freshclam, 40), (self.task_signatures, 10), (self.task_feeds, 30),
                            (self.task_rules, 12), (self.task_third, 8)):
            self._upd_span = (start, width)
            self.upd_progress(0)
            task()
            if self._upd.get("elenchi_nuovi"):
                self.index = None  # ricarico gli elenchi alla prossima scansione
            if self.stop_event.is_set():
                return
            self.upd_progress(1)
            start += width
        if self.engine and database_state() != before:
            self.engine.reload()
        if self._upd.get("mancanti"):
            self.ulog("Una parte delle definizioni non è disponibile ora: restano quelle precedenti.")
        self.ulog("Aggiornamento completato.")

    # ---- scansione
    def full_scan(self):
        """Scansione completa: sempre tutto il disco di sistema (C:), qualunque percorso sia scritto sopra."""
        self.start_scan(False, targets=[DEFAULT_SCAN_PATH])

    def path_scan(self):
        """Scansiona il percorso scritto (o scelto con Sfoglia) nella riga in alto."""
        self.start_scan(False, kind="Personalizzata")

    def start_scan(self, quick=False, targets=None, kind=None):
        folder = targets
        if not quick and not targets:
            folder = clean_path(self.path_var.get())  # accetta anche i percorsi incollati tra virgolette
            if not folder or not os.path.exists(folder):
                messagebox.showerror(tr("Errore"), tr("Percorso non valido."))
                return
            self.path_var.set(folder)
        if self.worker and self.worker.is_alive():
            messagebox.showinfo(tr("Occupato"), tr("C'e' gia' un'operazione in corso. Attendi che finisca oppure "
                                                   "fermala (Ferma nella scheda Scansione, Annulla nella scheda "
                                                   "Aggiornamenti)."))
            return
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.result_rows.clear()
        self.stop_event.clear()
        self.btn_scan.config(state="disabled")
        self.btn_quick.config(state="disabled")
        self.btn_path.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.sbar["value"] = 0
        self.spct.config(text="0%")
        self.progress.config(text=tr("Avvio..."))
        self.persist_choices()
        self.scan_kind = kind or ("Rapida" if quick else "Completa")
        self.worker = threading.Thread(target=self.scan_task, args=(None if quick else folder, quick),
                                       daemon=True)
        self.worker_kind, self._ran_scan = "scansione", True
        self.worker.start()
        self.paint_home()

    def stop_scan(self):
        scanning = str(self.btn_stop["state"]) == "normal"
        self.stop_event.set()
        self.targets = []  # niente scansioni in coda
        self.usb_waiting.clear()
        if scanning and self.scan_kind == "Settimanale":  # fermata da te: se ne riparla tra una settimana
            self.cfg["auto_weekly_stop"] = time.strftime("%Y-%m-%d %H:%M")
            save_config(self.cfg)
        for proc in (self.clam_proc, self.fresh_proc):
            if proc and proc.poll() is None:
                proc.terminate()
        if not scanning:
            self.ulog("Interruzione richiesta...")
            return
        self.btn_stop.config(state="disabled")
        self.progress.config(text=tr("Arresto in corso..."))
        self.log("Arresto della scansione...")
        threading.Thread(target=self.second.stop, daemon=True).start()
        threading.Thread(target=self.third.stop, daemon=True).start()
        if self.engine:
            # chiudo il motore: interrompe subito anche il file che sta analizzando
            threading.Thread(target=self.engine.stop, daemon=True).start()

    def try_quarantine(self, path, source, detail, defer=False, tries=2, count=True):
        """Prova a isolare il file e ritorna il testo per la colonna Stato.
        Se il file e' bloccato (ClamAV o Windows Defender lo stanno ancora usando) riprova per qualche
        secondo; con defer=True, se non basta, lo mette in coda e ci riprova a fine scansione."""
        last = None
        if kill_processes_for(path):
            self.log("   chiuso il programma in esecuzione da questo file")
        for attempt in range(tries):
            try:
                quarantine_file(path, source, detail)
                if count:  # i controlli automatici non entrano nel conteggio della scansione in corso
                    with self._lock:
                        self._quar += 1
                for name in disable_autostart_for(path):
                    self.log(f"   tolto dall'avvio automatico: {name}")
                return "IN QUARANTENA"
            except FileNotFoundError:
                self.log("   motivo: il file non c'e' piu' (probabilmente l'ha gia' rimosso la protezione di Windows)")
                return "File gia' sparito (rimosso dal sistema?)"
            except PermissionError as e:
                last = e
                if attempt < tries - 1:
                    time.sleep(0.5)
            except Exception as e:
                self.log(f"   motivo: {e}")
                return "Non spostato (errore)"
        self.log(f"   motivo: {last}")
        if defer:
            with self._lock:
                self._pending.append((path, source, detail))
            return "File in uso: riprovo a fine scansione"
        pending_save([i for i in pending_load() if i[0] != str(path)] + [[str(path), source, detail]])
        return "In uso: riprovo al prossimo avvio"

    def flush_pending(self):
        """Riprova a isolare i file che prima erano bloccati."""
        pending, self._pending = self._pending, []
        for path, source, detail in pending:
            status = self.try_quarantine(path, source, detail, defer=False, tries=5)
            self.q.put(("setstatus", path, status))
            for threat in self._threats:
                if threat["path"] == str(path):
                    threat["status"] = status
            if status == "IN QUARANTENA":
                self.log(f"In quarantena (secondo tentativo): {path}")
                self.q.put(("quarcount",))
            else:
                self.log(f"Ancora non spostato: {path}  [{status}]")

    def judge(self, source, path, detail, sha, strong, arrival=False):
        """Ritorna (azione, motivo). 'isola' = quarantena, 'segnala' = File sospetti, 'ignora' = falso allarme."""
        if sha and sha in verified_threats() and signer(path) != "microsoft":
            # l'ha controllata il creatore: vale piu' dei controlli automatici, chiunque l'abbia firmata
            return ("segnala", system_file()) if is_protected(path) else ("isola", "")
        if detail.startswith(("Heuristics.Broken", "Heuristics.Limits", "Heuristics.Encrypted")):
            return "ignora", "solo un'anomalia del file"
        if source == "Controllo nomi":
            return "segnala", "nome ingannevole"
        if "eicar" in detail.lower():
            return ("segnala", system_file()) if is_protected(path) else ("isola", "")
        pua = detail.startswith("PUA.")
        outside = arrival or from_outside(path)  # arrival: e' un file appena arrivato
        if pua and not outside:
            return "ignora", "categoria 'indesiderato' su un programma gia' installato"
        # solo le firme ufficiali del motore contano contro un file firmato o di Windows
        official = source == "Analisi firme" and not pua and not detail.endswith(".UNOFFICIAL")
        if not sha:
            return ("segnala", "non leggibile") if is_protected(path) else ("isola", "")
        owner = signer(path)
        if owner is None and installed_software(path):
            return "segnala", "non sono riuscito a controllare la firma"
        if owner == "microsoft":
            return "ignora", "firmato da Microsoft"
        if owner:
            return ("segnala", "firmato digitalmente") if official else ("ignora", "firmato digitalmente")
        if known_good(sha):
            return "ignora", "file noto e legittimo"
        if is_protected(path):
            return ("segnala", system_file()) if official else ("ignora", system_file())
        if source == AI_SOURCE:  # e' un parere, non una prova: mai spostato da solo
            return "segnala", "parere dell'IA: decidi tu"
        if pua:
            return "segnala", "programma potenzialmente indesiderato"
        if source == SECOND_SOURCE and not outside:
            return "segnala", "secondo motore su un programma installato"
        if detail.endswith(".UNOFFICIAL") and not outside:
            return "segnala", "firma non ufficiale su un programma installato"
        return "isola", ""

    def retry_saved(self):
        """File che l'altra volta erano bloccati."""
        (APP_DIR / "da_isolare.json").unlink(missing_ok=True)  # elenco delle versioni precedenti
        items, left = pending_load(), []
        for path, source, detail in items:
            if not os.path.isfile(path):
                continue
            try:
                if hash_sha256(path) in safe_hashes() and "eicar" not in detail.lower():
                    continue  # nel frattempo e' risultato sicuro
                quarantine_file(path, source, detail)
                disable_autostart_for(path)
                self.log(f"Messo in quarantena (era bloccato): {path}")
                self.q.put(("quarcount",))
            except OSError:
                left.append([path, source, detail])
        if items:
            pending_save(left)

    def found(self, source, path, detail, strong=False):
        """Segnala una minaccia e, se i controlli incrociati la confermano, la isola in quarantena."""
        try:
            sha = hash_sha256(path)
        except OSError:
            sha = None
        if sha and sha in safe_hashes() and "eicar" not in detail.lower():  # il file di prova si vede sempre
            suspects_remove(path)
            with self._lock:
                self._approved.add(path)  # solo il conteggio finale: una riga per file riempiva il registro
            return
        with self._lock:
            if path in self._reported:
                return  # gia' segnalato da un altro controllo
            self._reported.add(path)
            self._found += 1
        status = "Rilevato"
        if self.auto_quar.get():
            action, note = self.judge(source, path, detail, sha, strong)
            if action == "ignora":
                with self._lock:
                    self._found -= 1
                    self._ignored += 1
                    first = self._ignored <= 10
                if first:
                    debug(f"falso allarme scartato ({note}): {path} -> {detail}")
                return
            if action == "isola":
                status = self.try_quarantine(path, source, detail, defer=True)
            else:
                status = f"Non isolato: {note}"
        self._threats.append(dict(path=str(path), detail=detail, status=status))
        if status != "IN QUARANTENA" and os.path.isfile(path):
            suspects_add(path, source, detail, status.replace("Non isolato: ", ""))
            self.q.put(("quarcount",))
        self.q.put(("result", source, path, detail, status))
        self.log(f"!!! TROVATO [{source}] {path}  ->  {detail}  [{status}]")
        if status == "IN QUARANTENA":
            self.q.put(("quarcount",))

    def get_index(self):
        if self.index is None:
            self.index = load_index(self.active_feeds())
        return self.index

    def scan_task(self, folder, quick=False):
        with self.busy:
            try:
                self._scan(folder, quick)
            finally:
                self.second.stop()  # riparte in un paio di secondi quando serve
                self.third.stop()
                if (self.light or self.hidden) and self.engine:
                    self.engine.stop()  # libera la memoria
                    self.index = None

    def _scan(self, folder, quick):
        self._found = 0
        self._ignored = 0
        self._approved = set()
        self._quar = 0
        self._pending = []
        self._reported = set()
        self._threats = []
        self._lock = threading.Lock()
        cache = None
        try:
            if quick:
                self.q.put(("sbar", None, "Scansione rapida: preparo le zone a rischio..."))
                dirs, files = quick_scan_targets()
            else:
                dirs, files = list(folder) if isinstance(folder, list) else [folder], []
            if not dirs and not files:
                self.log("Nessuna posizione da controllare.")
                return

            self.q.put(("sbar", None, "Avvio del motore (la prima volta puo' richiedere un minuto)..."))
            debug(f"--- SCANSIONE {self.scan_kind} avviata: {', '.join(dirs + files)[:600]}")
            clam = find_clam_tool("clamscan")
            t_load = time.time()
            fast = bool(self.engine) and (self.engine.start() or
                                          (not self.stop_event.is_set() and self.engine.start()))
            t_load = time.time() - t_load
            spent = dict(motore=0.0, impronte=0.0, archivi=0.0, firme=0.0, secondo=0.0, terzo=0.0)
            second = self.second if self.second.available() else None
            second_errors = []
            third = self.third if self.third.available() else None
            third_errors = []
            slow = []  # (secondi, dimensione, percorso)
            errors = []

            def file_error(text):
                if self.stop_event.is_set():
                    return
                errors.append(1)
                if len(errors) <= 30:
                    debug("ERRORE FILE: " + text)

            blocked = []  # file che la protezione di Windows non lascia leggere

            def unreadable(path, text):
                if self.stop_event.is_set() or not blocked_by_windows(path):
                    file_error(text)
                    return
                blocked.append(path)
                self.q.put(("result", WINDOWS_SOURCE, path, "Windows ci ha trovato un virus", "Bloccato da Windows"))
            debug("motore veloce attivo" if fast else "ATTENZIONE: motore veloce NON attivo, uso quello lento")
            if self.stop_event.is_set():
                return
            if not fast and not clam:
                self.log("Attenzione: motore antivirus non trovato, controllo solo gli elenchi.")
            index = self.get_index()
            if not index:
                self.log("Attenzione: elenchi mancanti: usa la scheda Aggiornamenti.")
            if fast:
                cache = CleanCache.open(CACHE_STAMP)

            todo = queue.Queue(maxsize=4000)      # file da controllare
            alerts = queue.Queue()                # segnalazioni da verificare (non bloccano la scansione)
            local_done = threading.Event()
            flagged = set()
            unverified = []  # segnalazioni non ancora controllate quando premi Ferma
            cloud = []
            state = dict(done=0, skipped=0, total=None, current="", partial=0, heavy=0, ms=0, second=0, signed=0,
                         third=0)
            unfinished = []
            light = []
            heavy_time = []
            count_lock = threading.Lock()

            def wanted(path, size):
                ext = os.path.splitext(path)[1].lower()
                if not 0 < size <= CLAM_MAX_SIZE:
                    return False
                if not quick:
                    return ext not in SKIP_EXT
                # la rapida guarda cio' che puo' contenere codice (programmi, script, archivi, documenti)
                # e i file piccolissimi come quello di prova, qualunque nome abbiano
                return ext in HASH_EXT or (size in TEST_SIZE and ext not in SKIP_EXT | PARTIAL_EXT)

            def counter():
                n = 0
                for path, size in iter_entries(dirs, files):
                    if self.stop_event.is_set() or local_done.is_set():
                        return
                    if wanted(path, size):
                        n += 1
                state["total"] = n

            def put(item):
                while not self.stop_event.is_set():
                    try:
                        todo.put(item, timeout=0.5)
                        return
                    except queue.Full:
                        pass

            def producer():
                heavy = []
                try:
                    for path, size in iter_entries(dirs, files, cloud):
                        if self.stop_event.is_set():
                            break
                        if wanted(path, size):
                            if is_heavy(path, size):
                                heavy.append((path, size))
                            else:
                                put((path, size))
                    state["heavy"] = len(heavy)
                    for item in sorted(heavy, key=lambda i: i[1]):  # i grandi alla fine, dal piu' piccolo
                        put(item)
                except Exception as e:
                    debug(f"elenco file: {e!r}")
                finally:
                    for _ in range(workers):
                        put(None)

            def signature_of(path):
                t = time.time()
                signed = self.firme.status(path)
                spent["firme"] += time.time() - t
                return signed

            def second_check(path, size, sha, signed=None):
                """Secondo motore. True se riconosce il file. signed: esito della firma, se gia' controllata."""
                if not second or self.stop_event.is_set() or (cache and sha and cache.second_done(sha)):
                    return False
                ext = os.path.splitext(path)[1].lower()
                # "n" + impronta: gia' visto che non e' un programma (vale finche' il nome non lo rende tale)
                if cache and sha and ext not in RULES_EXT and cache.second_done("n" + sha):
                    return False
                if not second.applies(path, size):
                    if cache and sha and ext not in DATA_EXT:
                        cache.mark_second("n" + sha)
                    return False
                names = []
                signed = signature_of(path) if signed is None else signed
                if signed:  # firma valida: il suo parere verrebbe scartato comunque
                    with count_lock:
                        state["signed"] += signed != "microsoft"
                else:
                    if self.stop_event.is_set():
                        return False
                    t = time.time()
                    try:
                        names = second.scan(path)
                    except Exception as e:
                        if not self.stop_event.is_set():
                            second_errors.append(1)
                            if len(second_errors) <= 10:
                                debug(f"secondo motore su {path}: {e}")
                        return False  # non lo segno come controllato: ci riprovo la prossima volta
                    finally:
                        spent["secondo"] += time.time() - t
                    with count_lock:
                        state["second"] += 1
                if names:
                    flagged.add(path)
                    alerts.put(dict(source=SECOND_SOURCE, path=path, detail=names[0]))
                    return True
                if cache and sha:
                    cache.mark_second(sha)
                return False

            def third_check(path, size, sha, signed=None):
                """Terzo motore. True se il file gli sembra dannoso."""
                if not third or self.stop_event.is_set() or (cache and sha and cache.second_done("ai" + sha)):
                    return False
                if not third.applies(path, size):
                    return False
                if signature_of(path) if signed is None else signed:  # con una firma valida non serve
                    return False
                t = time.time()
                try:
                    probability = third.scan(path)
                except Exception as e:
                    if not self.stop_event.is_set():
                        third_errors.append(1)
                        if len(third_errors) <= 10:
                            debug(f"terzo motore su {path}: {e}")
                    return False
                finally:
                    spent["terzo"] += time.time() - t
                with count_lock:
                    state["third"] += 1
                if probability is not None and probability >= AI_SOGLIA:
                    flagged.add(path)
                    alerts.put(dict(source=AI_SOURCE, path=path, detail=ai_detail(probability)))
                    return True
                if cache and sha:
                    cache.mark_second("ai" + sha)
                return False

            def check(path, size):
                st = os.stat(path)
                key = (st.st_size, st.st_mtime_ns, change_time(path, st)) if cache else None
                ext = os.path.splitext(path)[1].lower()
                listable = ext in HASH_EXT and size <= HASH_MAX_SIZE
                if cache:
                    old = cache.unchanged(path, key)
                    if old and not (listable and any(h in index for h in old)):
                        if not second_check(path, size, old[2]):  # gia' pulito: passano solo i motori nuovi
                            third_check(path, size, old[2])
                        with count_lock:
                            state["skipped"] += 1
                            state["partial"] += cache.is_partial(old[2])
                        return
                state["current"] = path
                t0 = time.time()
                hashes = hash_file(path) if cache or (index and listable) else None
                spent["impronte"] += time.time() - t0
                scanned = cache.known_content(hashes[2]) if cache else None
                complete, hit, signed = True, False, None
                if scanned:
                    with count_lock:
                        state["skipped"] += 1  # contenuto identico a uno gia' analizzato
                        state["partial"] += cache.is_partial(hashes[2])
                elif fast and quick and ext in ARCHIVES_LIGHT and size > 1024 * 1024 and not from_outside(path):
                    light.append(1)  # rapida: archivio di un programma gia' installato, solo elenchi
                elif fast and not self.stop_event.is_set() and (signed := signature_of(path)) == "microsoft":
                    scanned = time.time()  # firmato da Microsoft: non serve far lavorare i motori
                    with count_lock:
                        state["ms"] += 1
                elif fast:
                    try:
                        heavy_file = is_heavy(path, size)
                        t1 = time.time()
                        sig = None if self.stop_event.is_set() else self.engine.scan(path)
                        scanned = time.time()
                        if heavy_file:
                            heavy_time.append(scanned - t1)
                        spent["motore"] += scanned - t1
                        if (sig and sig.startswith(PARTIAL)) or (not sig and scanned - t1 >= SCAN_LIMIT - 1):
                            sig = None
                            with count_lock:
                                state["partial"] += 1
                                unfinished.append(path)
                            if cache:
                                cache.mark_partial(hashes[2])
                        if sig:
                            hit = True
                            flagged.add(path)
                            alerts.put(dict(source="Analisi firme", path=path, detail=sig))
                    except Exception as e:
                        complete = False
                        unreadable(path, f"{path}: {e}")
                if index and (listable or ext in ARCHIVES_LIGHT) and not hit:
                    md5, sha1, sha = hashes
                    for h in (sha, sha1, md5):
                        fam = index.get(h)
                        if fam:
                            hit = True
                            flagged.add(path)
                            alerts.put(dict(source="Elenco minacce", path=path,
                                            detail=("Minaccia verificata" if h in verified_threats() else
                                                    f"Impronta nota: {h[:16]}..."),
                                            strong=bin(fam).count("1") >= 2))
                            break
                    if not hit and ext in (".zip", ".jar", ".apk"):
                        t2 = time.time()
                        inner = zip_hit(path, index)
                        spent["archivi"] += time.time() - t2
                        if inner:
                            hit = True
                            flagged.add(path)
                            alerts.put(dict(source="Elenco minacce", path=path,
                                            detail=f"Minaccia nell'archivio: {inner[0]}"))
                if not hit and DECEPTIVE_RE.search(path):
                    hit = True
                    alerts.put(dict(source="Controllo nomi", path=path,
                                    detail="Doppia estensione: finge di essere un documento o una foto"))
                if not hit:
                    hit = second_check(path, size, hashes[2] if hashes else None, signed)
                if not hit:
                    hit = third_check(path, size, hashes[2] if hashes else None, signed)
                if fast or not clam:
                    self.log(f"Controllato: {path}")
                if cache and complete and not hit and scanned and not self.stop_event.is_set():
                    cache.add(path, key, hashes, scanned)

            def worker():
                while not self.stop_event.is_set():
                    try:
                        item = todo.get(timeout=0.5)
                    except queue.Empty:
                        continue
                    if item is None:
                        if self.engine:
                            self.engine.close_session()
                        return
                    began = time.time()
                    try:
                        check(*item)
                        if time.time() - began > 3:
                            slow.append((time.time() - began, item[1], item[0]))
                    except OSError as e:
                        unreadable(item[0], f"{item[0]}: non leggibile ({e.strerror})")
                    except Exception as e:
                        file_error(f"{item[0]}: {e!r}")
                    with count_lock:
                        state["done"] += 1

            def judge_thread():
                while True:
                    alert = alerts.get()
                    if alert is None:
                        return
                    if self.stop_event.is_set():
                        unverified.append(alert)
                        continue
                    try:
                        self.found(**alert)
                    except Exception as e:
                        debug(f"verifica: {e!r}")
                        self.log(f"Impossibile verificare: {alert['path']}")

            def classic_engine():
                # riserva se il motore veloce non parte
                try:
                    listing = APP_DIR / "da_controllare.txt"
                    listing.write_text("\n".join(dirs + files), encoding="utf-8")
                    self.clam_proc = subprocess.Popen(
                        [clam, "-r", "--no-summary", f"--file-list={listing}", "--detect-pua=yes"]
                        + ([f"--database={ENGINE_DIR}"] if os.name != "nt" else [])
                        + clam_exclude_args(),
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                        errors="replace", creationflags=NO_WINDOW)
                    for line in self.clam_proc.stdout:
                        line = line.strip()
                        if line.endswith(" FOUND") and ": " in line:
                            path, sig = line[:-6].rsplit(": ", 1)
                            flagged.add(path)
                            alerts.put(dict(source="Analisi firme", path=path, detail=sig))
                        elif line.endswith(": OK"):
                            state["current"] = line[:-4]
                            self.log(f"Controllato: {line[:-4]}")
                        if self.stop_event.is_set():
                            self.clam_proc.terminate()
                            return
                    self.clam_proc.wait()
                except Exception as e:
                    debug(f"motore: {e!r}")
                    self.log("Errore del motore antivirus.")

            if fast:
                self.firme.ready()  # la prova delle firme una volta sola, prima di partire

            def start(fn):
                t = threading.Thread(target=fn, daemon=True)
                t.start()
                return t

            workers = scan_threads()
            started = time.time()
            start(counter)
            prod = start(producer)
            pool = [start(worker) for _ in range(workers)]
            if not fast and clam:
                pool.append(start(classic_engine))
            judge = start(judge_thread)

            while any(t.is_alive() for t in pool):
                time.sleep(0.4)
                if self.stop_event.is_set():
                    continue  # aspetto solo che i controlli in corso si chiudano
                done, total = state["done"], state["total"]
                name = state["current"]
                name = name if len(name) < 90 else "..." + name[-87:]
                if total is None:
                    self.q.put(("sbar", None, f"{done:,} file controllati (sto ancora contando)  -  {name}"))
                    continue
                elapsed = time.time() - started
                eta = (max(total - done, 0) * elapsed / done) if done > 20 and elapsed > 3 else None
                left = "calcolo..." if eta is None else fmt_time(eta)
                pct = min(99.0, done * 100 / total) if total else 99.0
                if state["heavy"] and total - done <= state["heavy"]:
                    name = "file grandi e archivi, i piu' lenti: " + name[-50:]
                self.q.put(("sbar", pct, f"{done:,} / {total:,} file  -  tempo rimasto circa {left}  -  {name}"))

            local_done.set()
            prod.join(timeout=2)
            alerts.put(None)
            while judge.is_alive():
                judge.join(timeout=0.5)
                if judge.is_alive() and not self.stop_event.is_set():
                    self.q.put(("sbar", 99, "File controllati. Verifico le segnalazioni..."))
            self.flush_pending()
            if self.stop_event.is_set():
                pending = {a["path"]: (a["source"], a["detail"]) for a in unverified if a["path"] not in self._reported}
                for path, found in pending.items():
                    self.recheck[path] = found
                    self.arrivals.put(("recheck", path, 0))
                if pending:
                    self.log(f"Segnalazioni trovate prima di fermare: {len(pending)}. Le controllo in sottofondo "
                             "e ti avviso se serve.")
                history_add(dict(date=time.strftime("%Y-%m-%d %H:%M"), kind=self.scan_kind,
                                 target=("zone a rischio" if quick else ", ".join(dirs)) + " (interrotta)",
                                 files=state["done"], threats=self._threats, quarantined=self._quar,
                                 seconds=int(time.time() - started)))
                return
            self.q.put(("sbar", 100, f"Scansione completata in {fmt_time(time.time() - started)}."))
            self.log(f"--- File controllati: {state['done']:,} (di cui {state['skipped']:,} gia' verificati "
                     "perche' invariati o identici) ---")
            self.log(f"Tempi: avvio motore {fmt_time(t_load)}; analisi {fmt_time(time.time() - started)}. "
                     f"Somma di tutti i lavori paralleli: motore {fmt_time(spent['motore'])}, "
                     f"secondo motore {fmt_time(spent['secondo'])}, firme {fmt_time(spent['firme'])}, "
                     f"impronte {fmt_time(spent['impronte'])}, archivi {fmt_time(spent['archivi'])}.")
            if state["ms"]:
                self.log(f"File di Windows e Microsoft riconosciuti dalla firma, senza passare dai motori: "
                         f"{state['ms']:,}.")
            if second:
                self.log(f"Secondo motore: {state['second']:,} file controllati"
                         + (f", {state['signed']:,} non necessari perche' firmati" if state["signed"] else "")
                         + (f", {len(second_errors):,} non riusciti." if second_errors else "."))
            if third:
                self.log(f"Terzo motore: {state['third']:,} file controllati in {fmt_time(spent['terzo'])}"
                         + (f", {len(third_errors):,} non riusciti." if third_errors else "."))
            if light:
                self.log(f"Archivi di programmi e giochi controllati con gli elenchi (scansione rapida): "
                         f"{len(light)}. La scansione completa li fa analizzare anche al motore.")
            if heavy_time:
                self.log(f"Archivi e file grandi analizzati dal motore: {len(heavy_time)}, "
                         f"in media {sum(heavy_time) / len(heavy_time):.1f} s ciascuno.")
            if state["partial"]:
                self.log(f"Attenzione: {state['partial']} file troppo grandi o complessi non sono stati analizzati "
                         "fino in fondo dal motore. Sono stati comunque confrontati con gli elenchi.")
                for path in unfinished[:15]:
                    self.log(f"   incompleto: {path}")
            if errors:
                self.log(f"File non controllati per errori: {len(errors)}")
            if blocked:
                self.log(f"Windows non lascia leggere {len(blocked)} file perché la sua protezione ci ha trovato "
                         "un virus (li trovi in Sicurezza di Windows, Cronologia protezione):")
                for path in blocked[:15]:
                    self.log(f"   bloccato da Windows: {path}")
            if cloud:
                self.log(f"File che stanno solo nel cloud, non su questo computer: {len(cloud)}. Non li scarico "
                         "apposta per controllarli.")
            if slow:
                self.log("File che hanno rallentato di piu':")
                for secs, size, path in sorted(slow, reverse=True)[:10]:
                    self.log(f"   {fmt_time(secs)}  ({fmt_size(size)})  {path}")
            if self._approved:
                self.log(f"File ignorati perche' gia' riconosciuti come sicuri: {len(self._approved)}")
            if self._ignored:
                self.log(f"Falsi allarmi scartati (file firmati, di sistema o noti): {self._ignored}")
            if self._found:
                self.log(f"--- Scansione completata: {self._found} file segnalati, "
                         f"{self._quar} messi in quarantena ---")
            elif blocked:
                self.log(f"--- Scansione completata: {len(blocked)} file bloccati dalla protezione di Windows ---")
            else:
                self.log("--- Scansione completata: nessuna minaccia trovata ---")
            kind = self.scan_kind
            history_add(dict(date=time.strftime("%Y-%m-%d %H:%M"), kind=kind,
                             target=", ".join(dirs) if not quick else "zone a rischio",
                             files=state["done"], threats=self._threats, quarantined=self._quar,
                             seconds=int(time.time() - started)))
            if kind == "Settimanale":
                outcome = (f"{self._found} file segnalati, {self._quar} in quarantena" if self._found
                           else f"{len(blocked)} file bloccati da Windows" if blocked else "nessuna minaccia")
                self.q.put(("notify", f"Scansione settimanale finita: {outcome}."))
            if quick:
                self.cfg["last_quick"] = time.strftime("%Y-%m-%d %H:%M")
                save_config(self.cfg)
            elif dirs == [DEFAULT_SCAN_PATH]:
                self.cfg["last_full"] = time.strftime("%Y-%m-%d %H:%M")
                save_config(self.cfg)
        except Exception as e:
            debug(f"scansione: {e!r}")
            self.log(f"Errore durante la scansione: {e}")
        finally:
            if cache:
                cache.close()
            if self.stop_event.is_set():
                self.q.put(("sdetail", "Scansione interrotta."))
            self.q.put(("done",))

    # ---- quarantena
    # ---- controlli automatici
    def auto_loop(self):
        """Ogni pochi secondi guarda se sono arrivati file nuovi o chiavette. Non analizza nulla."""
        watcher, drives, wait = None, None, AUTO_POLL
        while not self.stop_event_watch.wait(wait):
            wait = AUTO_POLL
            try:
                if self.cfg.get("auto_usb", True):
                    current = external_drives()
                    if drives is not None:
                        for root in sorted(current - drives):
                            self.q.put(("usb", root))
                    drives = current
                else:
                    drives = None
                if self.cfg.get("auto_download", True):
                    if watcher is None:
                        watcher = ArrivalWatcher(watched_folders())
                        debug(f"[auto] controllo i file nuovi in: {', '.join(watcher.folders)}")
                    started = time.time()
                    for path in watcher.poll():
                        if os.path.normcase(path) in GUARD_PATHS:  # le esche della guardia
                            continue
                        self.arrivals.put(("edit" if path in watcher.light else "file", path, 0))
                    wait = max(AUTO_POLL, 30 * (time.time() - started))  # cartelle enormi: guardo di rado
                else:
                    watcher = None
            except Exception as e:
                debug(f"[auto] {e!r}")
                wait = 60

    def program_loop(self):
        """Nota i programmi appena partiti: quelli firmati sono a posto, gli sconosciuti vanno controllati."""
        if self.stop_event_watch.wait(30):
            return
        while not self.stop_event_watch.wait(10 if MAC else PROGRAM_POLL):
            if not self.cfg.get("auto_programs", True):
                self.programs.pids = {}
                continue
            try:
                fresh = self.programs.poll()
                if fresh:
                    self.screen_programs(fresh)
            except Exception as e:
                debug(f"[programmi] {e!r}")
                self.stop_event_watch.wait(60)

    def screen_programs(self, paths):
        # fuori da Windows non ci sono firme da controllare: valgono i programmi del sistema e quelli installati
        sig = signatures(paths) if os.name == "nt" else {p: trusted_program(p) for p in paths}
        self.programs.verify([p for p in paths if sig.get(p)])
        for path in paths:
            if not sig.get(path):
                self.arrivals.put(("program", path, 0))

    def guard_loop(self):
        """Ogni minuto guarda le nuove estensioni e cosa si e' aggiunto all'avvio di Windows."""
        if self.stop_event_watch.wait(45):
            return
        tasks_due, autostart_seen = 0.0, False
        while True:
            try:
                if self.cfg.get("auto_ext", True):
                    for found in self.extensions.news():
                        self.q.put(("extension", found))
                if self.cfg.get("auto_startup", True):
                    items = registry_autostart() + folder_autostart() if os.name == "nt" else unix_autostart()
                    news = self.guard.news("sistema", items)
                    if os.name == "nt" and time.time() >= tasks_due and not fullscreen_busy():  # non durante un gioco
                        tasks_due = time.time() + 900
                        tasks = task_autostart()
                        if tasks is not None:  # un elenco non riuscito non deve cancellare quello noto
                            news += self.guard.news("attivita", tasks)
                    for item in news:
                        self.check_startup(item)
                if self.cfg.get("auto_defense", True):
                    if autostart_present():
                        autostart_seen = True
                    elif autostart_seen:  # c'era e non c'e' piu'
                        register_windows()
                        debug("[autodifesa] l'avvio automatico era stato tolto: rimesso")
                        self.q.put(("notify",
                                    "Qualcosa aveva tolto l'avvio automatico dell'antivirus: l'ho rimesso."))
            except Exception as e:
                debug(f"[guardia] {e!r}")
            if self.stop_event_watch.wait(60):
                return

    def check_startup(self, item):
        """Una voce nuova (o cambiata) all'avvio di Windows: chi e', e va segnalata?"""
        command = autostart_command(item)
        if cleanup_only(command):
            debug(f"[avvio] pulizia temporanea, ignorata: {item['name']}: {command}")
            return
        files = command_files(command)
        sig = signatures(files) if os.name == "nt" else {f: trusted_program(f) for f in files}
        unsigned = [f for f in files if not sig.get(f)]
        targets = [f for f in files if not is_script_host(f)]  # cio' che l'interprete esegue davvero
        hidden = uses_script_host(command) and (not targets or bool(SHADY_RE.search(command)))
        suspicious = bool(unsigned) or not files or hidden
        debug(f"[avvio] {'modificata' if item['changed'] else 'nuova'} voce {item['name']}: {command} "
              f"({'da controllare' if suspicious else 'firmata'})")
        if not suspicious:
            # aggiornamento di un programma, voce che va e viene, "solo al prossimo riavvio" lasciata da
            # un'installazione, componente di Windows: nessun avviso
            once = item["kind"] == "reg" and item["sub"].endswith("RunOnce")
            if item["changed"] or item["again"] or once or signer((targets or files)[0]) == "microsoft":
                return
        for path in unsigned:
            if os.path.splitext(path)[1].lower() in HASH_EXT:
                self.arrivals.put(("autostart", path, 0))
        self.q.put(("startup", dict(item, shown=command, suspicious=suspicious, active=True)))

    def arrival_worker(self):
        """Controlla uno alla volta cio' che arriva; il motore resta acceso solo finche' serve."""
        index, last = None, 0.0
        while not self.stop_event_watch.is_set():
            try:
                kind, path, tries = self.arrivals.get(timeout=1)
            except queue.Empty:
                busy = self.worker and self.worker.is_alive()
                if ((index is not None or self.auto_engine.proc
                        or ((self.second.procs or self.third.procs) and not busy))
                        and time.time() - last > AUTO_IDLE_STOP):
                    index = None  # libera la memoria
                    self.auto_engine.stop()
                    if not busy:
                        self.second.stop()
                        self.third.stop()
                continue
            if not self.arrival_wanted(kind) or not os.path.isfile(path):
                if kind == "program":
                    self.programs.done(path)
                continue
            if kind == "program" and path in self.hashed and fullscreen_busy():
                self.later(120, kind, path, 0)  # gia' confrontato con gli elenchi: non lo rileggo ogni volta
                continue
            self._arrival_busy = True
            try:
                if index is None and kind != "recheck":
                    index = self.index if self.index is not None else load_index(self.active_feeds())
                self.check_arrival(path, index, kind)
            except Exception as e:
                debug(f"[auto] non controllato {path}: {e!r}")
                if blocked_by_windows(path):
                    name = os.path.basename(path)
                    self.q.put(("checked", f"{name}, bloccato dalla protezione di Windows"))
                    self.q.put(("notify", f"{name}: Windows lo blocca perché ci ha trovato un virus."))
                elif tries < 3:
                    self.later(20, kind, path, tries + 1)
                else:
                    if kind == "program":
                        self.programs.done(path)  # ci riprovo al prossimo avvio, senza disturbarti
                    else:
                        self.q.put(("notify", f"Non sono riuscito a controllare {os.path.basename(path)}."))
            self._arrival_busy = False
            last = time.time()

    def arrival_wanted(self, kind):
        """False se l'interruttore di quel controllo e' stato spento nel frattempo."""
        key = {"file": "auto_download", "edit": "auto_download", "program": "auto_programs",
               "autostart": "auto_startup"}.get(kind)
        return key is None or self.cfg.get(key, True)

    def later(self, seconds, kind, path, tries):
        timer = threading.Timer(seconds, self.arrivals.put, [(kind, path, tries)])
        timer.daemon = True
        timer.start()

    def arrival_scan(self, path):
        """Usa il motore gia' acceso se c'e', altrimenti accende quello dei controlli automatici."""
        if self.engine.ready:
            try:
                return self.engine.scan(path)
            except Exception as e:  # per esempio chiuso con Ferma proprio ora
                debug(f"[auto] motore principale: {e!r}")
        if self.stop_event_watch.is_set() or not self.auto_engine.start():
            raise RuntimeError("motore non disponibile")
        return self.auto_engine.scan(path)

    def third_scan(self, path, arrival=False):
        """Probabilita' che il file sia dannoso secondo il terzo motore, o None se non lo guarda."""
        for _ in range(2):  # se viene spento proprio in quell'istante, riprovo
            try:
                if not (self.third.available() and self.third.applies(path, os.path.getsize(path), arrival)):
                    break
                return self.third.scan(path)
            except Exception as e:
                debug(f"[auto] terzo motore su {path}: {e}")
        return None

    def second_scan(self, path):
        """Nomi riconosciuti dal secondo motore; lista vuota se non trova nulla o non puo' controllare."""
        for _ in range(2):  # se viene spento proprio in quell'istante, riprovo
            try:
                if not (self.second.available() and self.second.applies(path, os.path.getsize(path))):
                    break
                return self.second.scan(path)
            except Exception as e:
                debug(f"[auto] secondo motore su {path}: {e}")
        return []

    def check_arrival(self, path, index, kind="file"):
        started = time.time()
        name = os.path.basename(path)
        md5, sha1, sha = hash_file(path)
        safe = sha in safe_hashes()
        if safe and os.path.getsize(path) > 1024:  # i piccolissimi li ricontrollo: il file di prova si vede sempre
            debug(f"[auto] gia' riconosciuto come sicuro: {path}")
            if kind == "program":
                self.programs.verify([path])
            return
        source, detail = self.recheck.pop(path, ("", "")) if kind == "recheck" else ("", "")
        known = None if index is None else next((h for h in (sha, sha1, md5) if h in index), None)
        # il motore non si accende per un documento che stai salvando di nuovo, ne' per un programma gia'
        # riconosciuto dagli elenchi (chiuderlo subito conta piu' di una seconda conferma); se stai giocando,
        # l'analisi di un programma aspetta che tu esca dallo schermo intero
        postpone = kind == "program" and not known and fullscreen_busy()
        partial = False
        engines = kind not in ("edit", "recheck") and not postpone and not (kind == "program" and known)
        signed = self.firme.status(path) if engines else ""
        if engines and signed != "microsoft":  # firmato da Microsoft: i motori non servono
            sig = self.arrival_scan(path)
            partial = bool(sig) and sig.startswith(PARTIAL)
            if sig and not partial:
                source, detail = "Analisi firme", sig
            if not detail and not known and not signed:
                names = self.second_scan(path)
                if names:
                    source, detail = SECOND_SOURCE, names[0]
            if not detail and not known and not signed:
                probability = self.third_scan(path, kind == "file")
                if probability is not None and probability >= AI_SOGLIA:
                    source, detail = AI_SOURCE, ai_detail(probability)
        if not detail and known:
            source, detail = "Elenco minacce", ("Minaccia verificata" if known in verified_threats() else
                                                f"Impronta nota: {known[:16]}...")
        if not detail and index is not None and path.lower().endswith(ARCHIVES_LIGHT):
            inner = zip_hit(path, index)
            if inner:
                source, detail = "Elenco minacce", f"Minaccia nell'archivio: {inner[0]}"
        if not detail and DECEPTIVE_RE.search(path):
            source, detail = "Controllo nomi", "Doppia estensione: finge di essere un documento o una foto"
        if postpone and not detail:
            self.hashed.add(path)
            self.later(120, kind, path, 0)
            return
        self.hashed.discard(path)
        status = ""
        if detail and safe and "eicar" not in detail.lower():
            debug(f"[auto] gia' riconosciuto come sicuro: {path}")
            detail = ""
        if detail:
            arrival = kind == "file" or from_outside(path)
            action, note = self.judge(source, path, detail, sha, False, arrival=arrival)
            if action == "ignora":
                debug(f"[auto] falso allarme scartato ({note}): {path} -> {detail}")
                detail = ""
            elif action == "isola":
                status = self.try_quarantine(path, source, detail, count=False)  # chiude anche il programma
            else:
                status = f"Non isolato: {note}"
        if not detail:
            if kind == "program":
                self.programs.verify([path])
            outcome = "controllato solo in parte" if partial else "nessuna minaccia"
            debug(f"[auto] {outcome}: {path}")
            self.q.put(("checked", f"{name}, {outcome}"))
            return
        if kind == "program":
            if status.startswith("Non isolato"):
                self.programs.verify([path])  # decidi tu in File sospetti: non te lo ripeto finche' non cambia
            else:
                self.programs.done(path)
        if status != "IN QUARANTENA" and os.path.isfile(path):
            suspects_add(path, source, detail, status.replace("Non isolato: ", ""))
        self.log(f"!!! TROVATO [{source}] {path}  ->  {detail}  [{status}]")
        self.q.put(("result", source, path, detail, status))
        self.q.put(("quarcount",))
        history_kind = {"program": "Programma avviato", "recheck": "Verifica",
                        "autostart": "Avvio automatico"}.get(kind, "Automatica")
        history_add(dict(date=time.strftime("%Y-%m-%d %H:%M"), kind=history_kind, target=path, files=1,
                         threats=[dict(path=path, detail=detail, status=status)],
                         quarantined=int(status == "IN QUARANTENA"), seconds=int(time.time() - started)))
        self.q.put(("history",))
        self.q.put(("checked", f"{name}, segnalato"))
        if status == "IN QUARANTENA":
            text = (f"{name} era appena partito ed è una minaccia: chiuso e spostato in quarantena."
                    if kind == "program" else f"Minaccia in {name}: spostato in quarantena.")
        else:
            text = (f"Programma sospetto in funzione: {name}. " if kind == "program" else f"File sospetto: {name}. "
                    ) + "Apri Mio Antivirus e guarda File sospetti."
        self.q.put(("notify", text))

    def startup_alert(self, item):
        """Avvisa che qualcosa parte da solo con Windows; se non e' firmato chiede cosa fare."""
        name = item["name"]
        if not item["suspicious"] or fullscreen_busy():
            if os.name == "nt":
                self.notify(f"{name} si è aggiunto ai programmi che partono con Windows. Se non lo volevi: "
                            "Mio Antivirus, Strumenti, Programmi all'avvio.")
            else:
                self.notify(f"{name} si è aggiunto ai programmi che si avviano da soli. Se non lo volevi: "
                            "Mio Antivirus, Strumenti, Programmi all'avvio.")
            return
        command = item["shown"]
        if len(command) > 220:
            command = command[:217] + "..."

        def off():
            def work():
                self.change_startup([item], False)
                self.q.put(("tool_reload", "startup", False))
            threading.Thread(target=work, daemon=True).start()
        if os.name != "nt":
            text = (f"Si è aggiunto ai programmi che si avviano da soli:\n\n{name}\n{command}\n\n"
                    "Non è un programma di sistema né installato. Se non sai che cos'è, disattivalo.")
        else:
            admin = "" if item["where"] == "Utente" else " (Windows può chiedere il permesso di amministratore)"
            text = (f"Si è aggiunto ai programmi che partono con Windows:\n\n{name}\n{command}\n\n"
                    f"Non lo riconosco come programma firmato. Se non sai che cos'è, disattivalo{admin}.")
        self.popup(text, [("Disattivalo", off), ("Lascialo", None)])

    def extension_alert(self, browser, name, risk, detail):
        text = (f"Nuova estensione in {browser}: {name}\nRischio {risk.lower()}: {detail}.\n\nSe non l'hai "
                f"aggiunta tu, rimuovila da {browser}: Menu, Estensioni, Gestisci estensioni.")
        debug(f"[estensioni] {browser}: {name} (rischio {risk}: {detail})")
        if risk == "Alto" and not fullscreen_busy():
            self.popup(text, [("Ho capito", None)])
        else:
            self.notify(text.replace("\n\n", " ").replace("\n", " "),
                        shown=tr(text).replace("\n\n", " ").replace("\n", " "))

    def popup(self, text, buttons):
        """Riquadro in basso a destra, sopra le altre finestre ma senza bloccare niente."""
        win = tk.Toplevel(self)
        win.title("Mio Antivirus")
        win.configure(bg=ttk.Style(self).lookup(".", "background"))
        win.resizable(False, False)
        win.attributes("-topmost", True)
        ttk.Label(win, text=tr(text), justify="center", wraplength=420, padding=(30, 18)).pack()
        row = ttk.Frame(win)
        row.pack(padx=16, pady=(0, 16))

        def press(action):
            win.destroy()
            if action:
                action()
        for label, action in buttons:
            ttk.Button(row, text=tr(label), command=lambda a=action: press(a)).pack(side="left", padx=6)
        win.update_idletasks()
        self.popups = [w for w in self.popups if w.winfo_exists()]
        above = sum(w.winfo_reqheight() + 40 for w in self.popups)  # non uno sopra l'altro
        self.popups.append(win)
        top = max(10, win.winfo_screenheight() - win.winfo_reqheight() - 90 - above)
        win.geometry(f"+{win.winfo_screenwidth() - win.winfo_reqwidth() - 24}+{top}")
        return win

    def notify(self, text, shown=None):
        """Avviso di Windows: nel registro resta in italiano, a schermo nella lingua scelta."""
        debug(f"[avviso] {text}")
        shown = tr(text) if shown is None else shown
        if self.tray:
            try:
                self.tray.notify(shown[:250], "Mio Antivirus")
                return
            except Exception as e:
                debug(f"avviso: {e!r}")
        if os.name != "nt" and system_notify(shown[:250]):
            return
        messagebox.showinfo("Mio Antivirus", shown)

    def usb_prompt(self, root):
        if not self.cfg.get("auto_usb", True):
            return
        debug(f"[auto] collegata un'unita': {root}")
        drive = drive_label(root)
        if fullscreen_busy():  # non interrompo giochi e video
            if os.name == "nt":
                self.notify(f"Hai collegato l'unità {drive}. Per controllarla: tasto destro sull'unità, "
                            "Scansiona con Mio Antivirus.")
            else:
                self.notify(f"Hai collegato l'unità {drive}. Per controllarla apri Mio Antivirus e premi "
                            "Scegli cartella.")
            return
        self.popup(f"Hai collegato un'unità ({drive}).\nVuoi controllarla?",
                   [("Scansiona", lambda: self.usb_scan(root)), ("No, grazie", None)])

    def usb_scan(self, root, waiting=False):
        if not os.path.isdir(root) or (waiting and root not in self.usb_waiting):
            self.usb_waiting.discard(root)  # tolta, oppure hai premuto Ferma
            return
        if self.worker and self.worker.is_alive():
            if not waiting:
                self.notify(f"C'è già un'operazione in corso: controllo {drive_label(root)} appena finisce.")
            self.usb_waiting.add(root)
            self.after(3000, self.usb_scan, root, True)
            return
        self.usb_waiting.discard(root)
        self.show_window()
        self.nb.select(self.scan_tab)
        self.path_var.set(root)
        self.start_scan(False, targets=[root], kind="Chiavetta USB")

    def auto_tick(self):
        try:
            self.auto_jobs()
            self.flush_detections()
            self.daily_report()
        except Exception as e:
            debug(f"[auto] {e!r}")
        self.after(60000, self.auto_tick)

    def auto_jobs(self):
        """Aggiornamento ogni sei ore e scansione settimanale, solo quando non disturbano."""
        cfg = self.cfg
        self.check_program(PROGRAM_CHECK_HOURS * 3600)
        if time.time() - self.launched < 600:
            return  # appena acceso il computer ha gia' da fare
        if (self.worker and self.worker.is_alive()) or self.targets or fullscreen_busy():
            return
        idle = idle_seconds()
        due = is_stale(cfg.get("last_freshclam"), UPDATE_HOURS) or self.rules_missing()
        # aspetto una pausa; se pero' il database ha gia' un giorno lo aggiorno anche mentre usi il computer
        # con il server delle firme in pausa il resto si aggiorna al solito ritmo, non ogni due ore
        if (due and is_stale(cfg.get("auto_update_try"), UPDATE_HOURS if fresh_paused(cfg) else 2)
                and (idle >= 120 or is_stale(cfg.get("last_freshclam"), 24))):
            if UPDATE_CONF.exists() and time.time() - self._checked_at > 600:
                self.check_program()  # prima il programma: se ce n'e' uno nuovo si installa quello
                return
            if self._checking or (self.restart_to and not self.restart_blocked()):
                return
            cfg["auto_update_try"] = time.strftime("%Y-%m-%d %H:%M")
            self.ulog("Aggiornamento automatico in corso...")
            self.run_bg(self.task_update_all)
            return
        def older(days):
            return all(is_stale(cfg.get(k), days * 24) for k in ("last_quick", "last_full"))
        scanned_once = any(cfg.get(k, "mai") != "mai" for k in ("last_quick", "last_full"))
        if (cfg.get("auto_weekly", True) and older(7) and is_stale(cfg.get("auto_weekly_try"), 24)
                and is_stale(cfg.get("auto_weekly_stop"), 7 * 24)
                and (idle >= 300 or (scanned_once and older(10)))):
            cfg["auto_weekly_try"] = time.strftime("%Y-%m-%d %H:%M")
            if os.name == "nt":
                self.notify("Scansione rapida settimanale avviata. Per fermarla: tasto destro sull'icona, "
                            "Ferma scansione.")
            else:
                self.notify("Scansione rapida settimanale avviata. Per fermarla: menu dell'icona, Ferma scansione.")
            self.start_scan(True, kind="Settimanale")

    def quarantine(self):
        """Sposta in quarantena le righe selezionate nella tabella dei risultati."""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(tr("Quarantena"), tr("Seleziona prima uno o piu' risultati."))
            return
        if not messagebox.askyesno(tr("Quarantena"), tr(f"Spostare {len(sel)} file in quarantena?")):
            return
        for item in sel:
            source, path, detail, status = self.row_values(item)
            if status == "IN QUARANTENA":
                continue
            if is_protected(path):
                self.log(f"Non spostato (file di Windows): {path}")
                continue
            status = self.try_quarantine(path, source, detail, count=False)
            self.set_row_status(item, status)
            self.log(f"In quarantena: {path}" if status == "IN QUARANTENA" else f"{path}: {status}")
            if status == "IN QUARANTENA":
                suspects_remove(path)
        self.refresh_quar_count()

    def mark_safe(self):
        """I file selezionati non verranno piu' segnalati (si ricorda la loro impronta)."""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(tr("Segna come sicuro"), tr("Seleziona prima uno o piu' risultati."))
            return
        if not messagebox.askyesno(tr("Segna come sicuro"), tr(f"Segnare {len(sel)} file come sicuri?\n"
                                                             "Non verranno piu' segnalati finche' restano identici.")):
            return
        for item in sel:
            source, path, detail, status = self.row_values(item)
            try:
                allow_add(hash_sha256(path))
                suspects_remove(path)
                detection_add(path, source, detail, "segnato come sicuro da chi usa il computer", kind="utente")
                self.set_row_status(item, "Approvato da te")
                self.log(f"Segnato come sicuro: {path}")
                self.refresh_suspects()
            except OSError as e:
                self.log(f"Impossibile leggere {path}: {e}")

    def refresh_quar_count(self):
        self.refresh_suspects()
        self.btn_quar.config(text=tr(f"Quarantena ({len(quar_load())})"))
        win = getattr(self, "quar_win", None)
        if win is not None and win.winfo_exists():
            self.refresh_quar_window()

    def open_quarantine(self):
        win = getattr(self, "quar_win", None)
        if win is not None and win.winfo_exists():
            win.lift()
            self.refresh_quar_window()
            return
        win = tk.Toplevel(self)
        win.configure(bg=ttk.Style(self).lookup(".", "background"))
        win.title(tr("Quarantena"))
        win.geometry("980x440")
        self.quar_win = win
        ttk.Label(win, wraplength=950, text=tr("File messi in quarantena: sono isolati e rinominati, quindi non "
                                               "possono essere eseguiti.")).pack(anchor="w", padx=8, pady=8)
        cols = ("data", "file", "fonte", "dettaglio", "dimensione")
        tv = ttk.Treeview(win, columns=cols, show="headings", selectmode="extended")
        for c, w in zip(cols, (120, 380, 130, 230, 80)):
            tv.heading(c, text=tr(c.capitalize()))
            tv.column(c, width=w, anchor="w")
        fit_headings(self, tv)
        tv.pack(fill="both", expand=True, padx=8)
        self.quar_tree = tv
        row = ttk.Frame(win)
        row.pack(fill="x", padx=8, pady=8)
        ttk.Button(row, text=tr("Ripristina selezionati"), command=self.quar_restore_selected).pack(side="left")
        ttk.Button(row, text=tr("Elimina definitivamente"), command=self.quar_delete_selected).pack(side="left", padx=8)
        ttk.Button(row, text=tr("Chiudi"), command=win.destroy).pack(side="right")
        self.refresh_quar_window()

    def refresh_quar_window(self):
        tv = self.quar_tree
        for i in tv.get_children():
            tv.delete(i)
        safe = verified_safe()
        for it in reversed(quar_load()):
            mark = "FALSO ALLARME \u00b7 " if safe and quar_sha(it) in safe else ""
            tv.insert("", "end", iid=it["id"], values=(it["date"], it["original"], tr(it["source"]),
                                                        tr(mark) + tr(it["detail"]), fmt_size(it.get("size", 0))))

    def quar_restore_selected(self):
        sel = self.quar_tree.selection()
        if not sel:
            messagebox.showinfo(tr("Quarantena"), tr("Seleziona prima uno o piu' file."), parent=self.quar_win)
            return
        if not messagebox.askyesno(tr("Ripristina"), tr(f"Ripristinare {len(sel)} file nella posizione originale?\n"
                                                        "Potrebbero essere pericolosi."), parent=self.quar_win):
            return
        errors = []
        for qid in sel:
            try:
                quar_restore(qid)
            except Exception as e:
                errors.append(tr(str(e)))
        self.refresh_quar_count()
        if errors:
            messagebox.showwarning(tr("Ripristina"), "\n".join(errors), parent=self.quar_win)

    def quar_delete_selected(self):
        sel = self.quar_tree.selection()
        if not sel:
            messagebox.showinfo(tr("Quarantena"), tr("Seleziona prima uno o piu' file."), parent=self.quar_win)
            return
        if not messagebox.askyesno(tr("Elimina"), tr(f"Eliminare definitivamente {len(sel)} file?\n"
                                                     "L'operazione non si puo' annullare."), parent=self.quar_win):
            return
        for qid in sel:
            try:
                quar_delete(qid)
            except Exception as e:
                messagebox.showwarning(tr("Elimina"), tr(str(e)), parent=self.quar_win)
        self.refresh_quar_count()


# ----------------------------------------------------------------- lavori dei processi di appoggio
def prova_firme():
    """In un processo a parte: se le chiamate a Windows non andassero, si chiuderebbe lui e non il programma.
    Esce con 0 solo se un file di Windows risulta firmato da Microsoft e lo stesso file alterato no."""
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    found = {}
    for name in ("notepad.exe", "cmd.exe", "whoami.exe", "sort.exe", "find.exe", "kernel32.dll", "ntdll.dll",
                 "ntoskrnl.exe"):
        path = os.path.join(system, name)
        if os.path.isfile(path):
            how, who = firma(path)
            if who == MICROSOFT_ORG:
                found[path] = how
    if not found:
        return 1
    if firma(os.path.abspath(__file__))[0]:  # il programma non e' firmato
        return 2
    APP_DIR.mkdir(parents=True, exist_ok=True)
    copy = APP_DIR / f"prova_firma_{os.getpid()}.dll"
    try:
        for how in ("incorporata", "catalogo"):
            originals = [p for p in found if found[p] == how]
            if originals:
                data = bytearray(Path(min(originals, key=os.path.getsize)).read_bytes())
                data[len(data) // 2] ^= 0xFF
                copy.write_bytes(bytes(data))
                if firma(copy)[0]:
                    return 3
    finally:
        try:
            copy.unlink()
        except OSError:
            pass
    kinds = list(found.values())
    print(json.dumps({"incorporate": kinds.count("incorporata"), "catalogo": kinds.count("catalogo")}))
    return 0


def motore2(rules_path):
    """Secondo motore: riceve un percorso per riga e risponde con le regole che lo riconoscono."""
    import yara_x
    rules = yara_x.Rules.deserialize_from(io.BytesIO(zlib.decompress(Path(rules_path).read_bytes())))
    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(60)
    sys.stdout.write("pronto\n")
    sys.stdout.flush()
    for line in sys.stdin:
        try:
            out = {"r": [r.identifier for r in scanner.scan_file(json.loads(line)).matching_rules]}
        except Exception as e:
            out = {"e": str(e)[:200]}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


def motore3(model_path):
    """Terzo motore: riceve un percorso per riga e risponde con la probabilita' che sia dannoso."""
    data = Path(model_path).read_bytes()
    if hashlib.sha256(data).hexdigest() != AI_SHA256:
        return 1
    forest = Forest(data.decode("utf-8", errors="replace"))
    for name in ("numpy", "pefile"):
        importlib.import_module(name)  # se mancano meglio saperlo subito
    sys.stdout.write("pronto\n")
    sys.stdout.flush()
    for line in sys.stdin:
        try:
            with open(json.loads(line), "rb") as f:
                content = f.read(AI_MAX + 1)
            values = ai_features(content) if len(content) <= AI_MAX else None
            out = {"p": None if values is None else forest.score(values.tolist())}
        except Exception as e:
            out = {"e": str(e)[:200]}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


def compila_regole(out_path):
    """Legge dallo standard input lo zip delle regole, le prova su file puliti e le salva gia' compilate."""
    import yara_x
    with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z:
        texts = [z.read(n).decode("utf-8", errors="replace") for n in z.namelist()
                 if n.lower().endswith((".yar", ".yara"))]
    compiler = yara_x.Compiler(relaxed_re_syntax=True)
    count = 0
    for text in texts:
        compiler.add_source(text)
        count += len(re.findall(r"(?m)^[ \t]*(?:(?:private|global)\s+)*rule\s+\w", text))
    if not count:
        return 1
    rules = compiler.build()
    scanner = yara_x.Scanner(rules)  # regole che riconoscessero qualunque cosa farebbero danni
    for sample in (b"\0" * 65536, b"Testo di prova. " * 4096, Path(sys.executable).read_bytes()):
        if list(scanner.scan(sample).matching_rules):
            return 2
    buffer = io.BytesIO()
    rules.serialize_into(buffer)
    write_atomic(Path(out_path), zlib.compress(buffer.getvalue(), 6))
    write_atomic(Path(out_path).with_suffix(".versione"), rules_engine_version())
    print(count)
    return 0


# ----------------------------------------------------------------- traduzioni
# frase italiana -> la stessa frase nelle altre lingue ({0}, {1}: parti variabili)
CATALOG = r"""
@@ Protezione di Windows
en Windows protection
es Protección de Windows
fr Protection Windows
de Windows-Schutz
pt Proteção do Windows
pl Ochrona systemu Windows
ru Защита Windows
zh Windows 保护
ja Windows の保護
@@ al momento le segnalazioni sono chiuse
en reports are closed at the moment
es en este momento los envíos están cerrados
fr les signalements sont fermés pour le moment
de Berichte werden derzeit nicht angenommen
pt no momento os envios estão fechados
pl zgłoszenia są obecnie zamknięte
ru приём сообщений сейчас закрыт
zh 目前暂不接收反馈
ja 現在、レポートは受け付けていません
@@ il servizio ha risposto con l'errore {0}
en the service answered with error {0}
es el servicio respondió con el error {0}
fr le service a répondu avec l'erreur {0}
de der Dienst hat mit Fehler {0} geantwortet
pt o serviço respondeu com o erro {0}
pl usługa odpowiedziała błędem {0}
ru служба ответила ошибкой {0}
zh 服务返回了错误 {0}
ja サービスがエラー {0} を返しました
@@ controlla la connessione a internet
en check your internet connection
es comprueba la conexión a internet
fr vérifiez la connexion internet
de prüfe die Internetverbindung
pt verifique a conexão com a internet
pl sprawdź połączenie z internetem
ru проверьте подключение к интернету
zh 请检查网络连接
ja インターネット接続を確認してください
@@ Secondo motore
en Second engine
es Segundo motor
fr Second moteur
de Zweite Engine
pt Segundo motor
pl Drugi silnik
ru Второй движок
zh 第二引擎
ja 第2エンジン
@@ voce non trovata
en entry not found
es elemento no encontrado
fr élément introuvable
de Eintrag nicht gefunden
pt item não encontrado
pl nie znaleziono pozycji
ru запись не найдена
zh 未找到该项目
ja 項目が見つかりません
@@ esiste gia' un file in {0}
en a file already exists at {0}
es ya existe un archivo en {0}
fr un fichier existe déjà dans {0}
de in {0} gibt es bereits eine Datei
pt já existe um arquivo em {0}
pl w {0} istnieje już plik
ru файл уже существует: {0}
zh {0} 中已存在同名文件
ja {0} には既にファイルがあります
@@ RAPPORTO SCANSIONI - Mio Antivirus
en SCAN REPORT - Mio Antivirus
es INFORME DE ANÁLISIS - Mio Antivirus
fr RAPPORT D'ANALYSES - Mio Antivirus
de SCAN-BERICHT - Mio Antivirus
pt RELATÓRIO DE VERIFICAÇÕES - Mio Antivirus
pl RAPORT ZE SKANOWAŃ - Mio Antivirus
ru ОТЧЁТ О ПРОВЕРКАХ - Mio Antivirus
zh 扫描报告 - Mio Antivirus
ja スキャンレポート - Mio Antivirus
@@ Aggiornamento
en Update
es Actualización
fr Mise à jour
de Update
pt Atualização
pl Aktualizacja
ru Обновление
zh 更新
ja 更新
@@   Durata: {0}
en   Duration: {0}
es   Duración: {0}
fr   Durée : {0}
de   Dauer: {0}
pt   Duração: {0}
pl   Czas trwania: {0}
ru   Длительность: {0}
zh   用时：{0}
ja   所要時間: {0}
@@   File controllati: {0}  -  segnalati: {1}  -  in quarantena: {2}  -  durata: {3}
en   Files checked: {0}  -  flagged: {1}  -  quarantined: {2}  -  duration: {3}
es   Archivos analizados: {0}  -  señalados: {1}  -  en cuarentena: {2}  -  duración: {3}
fr   Fichiers analysés : {0}  -  signalés : {1}  -  en quarantaine : {2}  -  durée : {3}
de   Geprüfte Dateien: {0}  -  gemeldet: {1}  -  in Quarantäne: {2}  -  Dauer: {3}
pt   Arquivos verificados: {0}  -  sinalizados: {1}  -  em quarentena: {2}  -  duração: {3}
pl   Sprawdzone pliki: {0}  -  zgłoszone: {1}  -  w kwarantannie: {2}  -  czas: {3}
ru   Проверено файлов: {0}  -  отмечено: {1}  -  в карантине: {2}  -  длительность: {3}
zh   已检查文件：{0}  -  已标记：{1}  -  已隔离：{2}  -  用时：{3}
ja   検査ファイル数: {0}  -  検出: {1}  -  隔離: {2}  -  所要時間: {3}
@@ Scansiona con Mio Antivirus
en Scan with Mio Antivirus
es Analizar con Mio Antivirus
fr Analyser avec Mio Antivirus
de Mit Mio Antivirus scannen
pt Verificar com Mio Antivirus
pl Skanuj za pomocą Mio Antivirus
ru Проверить с помощью Mio Antivirus
zh 使用 Mio Antivirus 扫描
ja Mio Antivirus でスキャン
@@ Apri
en Open
es Abrir
fr Ouvrir
de Öffnen
pt Abrir
pl Otwórz
ru Открыть
zh 打开
ja 開く
@@ Ferma scansione
en Stop scan
es Detener análisis
fr Arrêter l'analyse
de Scan stoppen
pt Parar verificação
pl Zatrzymaj skanowanie
ru Остановить проверку
zh 停止扫描
ja スキャンを停止
@@ Esci
en Exit
es Salir
fr Quitter
de Beenden
pt Sair
pl Zakończ
ru Выход
zh 退出
ja 終了
@@ Mio Antivirus - protezione attiva
en Mio Antivirus - protection active
es Mio Antivirus - protección activa
fr Mio Antivirus - protection active
de Mio Antivirus - Schutz aktiv
pt Mio Antivirus - proteção ativa
pl Mio Antivirus - ochrona aktywna
ru Mio Antivirus - защита включена
zh Mio Antivirus - 保护已开启
ja Mio Antivirus - 保護は有効です
@@ Firewall
en Firewall
es Firewall
fr Pare-feu
de Firewall
pt Firewall
pl Zapora
ru Брандмауэр
zh 防火墙
ja ファイアウォール
@@ disattivato in almeno un profilo
en turned off in at least one profile
es desactivado en al menos un perfil
fr désactivé sur au moins un profil
de in mindestens einem Profil ausgeschaltet
pt desativado em pelo menos um perfil
pl wyłączona w co najmniej jednym profilu
ru отключён хотя бы в одном профиле
zh 至少有一个配置文件中已关闭
ja 少なくとも1つのプロファイルで無効
@@ Protezione in tempo reale di Windows
en Windows real-time protection
es Protección en tiempo real de Windows
fr Protection en temps réel de Windows
de Windows-Echtzeitschutz
pt Proteção em tempo real do Windows
pl Ochrona w czasie rzeczywistym Windows
ru Защита Windows в реальном времени
zh Windows 实时保护
ja Windows のリアルタイム保護
@@ Controllo account utente
en User Account Control
es Control de cuentas de usuario
fr Contrôle de compte d'utilisateur
de Benutzerkontensteuerung
pt Controle de Conta de Usuário
pl Kontrola konta użytkownika
ru Контроль учётных записей
zh 用户账户控制
ja ユーザーアカウント制御
@@ Aggiornamenti di Windows
en Windows updates
es Actualizaciones de Windows
fr Mises à jour Windows
de Windows-Updates
pt Atualizações do Windows
pl Aktualizacje Windows
ru Обновления Windows
zh Windows 更新
ja Windows の更新
@@ ultimo il {0} ({1} giorni fa)
en last one on {0} ({1} days ago)
es la última el {0} (hace {1} días)
fr dernière le {0} (il y a {1} jours)
de letztes am {0} (vor {1} Tagen)
pt a última em {0} (há {1} dias)
pl ostatnia: {0} ({1} dni temu)
ru последнее: {0} (дней назад: {1})
zh 上次：{0}（{1} 天前）
ja 最終: {0}（{1}日前）
@@ File hosts
en Hosts file
es Archivo hosts
fr Fichier hosts
de Hosts-Datei
pt Arquivo hosts
pl Plik hosts
ru Файл hosts
zh hosts 文件
ja hosts ファイル
@@ non modificato
en not modified
es sin modificaciones
fr non modifié
de nicht verändert
pt não modificado
pl bez zmian
ru не изменён
zh 未被修改
ja 変更なし
@@ {0} righe aggiunte: controlla
en {0} lines added: check them
es {0} líneas añadidas: revísalas
fr {0} lignes ajoutées : à vérifier
de {0} Zeilen hinzugefügt: bitte prüfen
pt {0} linhas adicionadas: verifique
pl dodane wiersze: {0}, sprawdź je
ru добавлено строк: {0}, проверьте
zh 新增了 {0} 行：请检查
ja {0} 行追加されています: 確認してください
@@ Alto
en High
es Alto
fr Élevé
de Hoch
pt Alto
pl Wysokie
ru Высокий
zh 高
ja 高
@@ Basso
en Low
es Bajo
fr Faible
de Niedrig
pt Baixo
pl Niskie
ru Низкий
zh 低
ja 低
@@ Medio
en Medium
es Medio
fr Moyen
de Mittel
pt Médio
pl Średnie
ru Средний
zh 中
ja 中
@@ Controllo download
en Download check
es Control de descargas
fr Contrôle des téléchargements
de Download-Prüfung
pt Verificação de downloads
pl Kontrola pobranych
ru Проверка загрузок
zh 下载检查
ja ダウンロード検査
@@ Controllo programmi
en Program check
es Control de programas
fr Contrôle des programmes
de Programm-Prüfung
pt Verificação de programas
pl Kontrola programów
ru Проверка программ
zh 程序检查
ja プログラム検査
@@ Guardia avvio
en Startup guard
es Vigilancia del inicio
fr Garde du démarrage
de Autostart-Wächter
pt Vigia da inicialização
pl Strażnik autostartu
ru Контроль автозагрузки
zh 启动项守护
ja スタートアップ監視
@@ Guardia estensioni
en Extension guard
es Vigilancia de extensiones
fr Garde des extensions
de Erweiterungs-Wächter
pt Vigia de extensões
pl Strażnik rozszerzeń
ru Контроль расширений
zh 扩展守护
ja 拡張機能監視
@@ Controllo chiavette
en USB drive check
es Control de memorias USB
fr Contrôle des clés USB
de USB-Prüfung
pt Verificação de pendrives
pl Kontrola pendrive'ów
ru Проверка флешек
zh U 盘检查
ja USB 検査
@@ Scansione settimanale
en Weekly scan
es Análisis semanal
fr Analyse hebdomadaire
de Wöchentlicher Scan
pt Verificação semanal
pl Cotygodniowe skanowanie
ru Еженедельная проверка
zh 每周扫描
ja 週次スキャン
@@ Tutti
en All users
es Todos los usuarios
fr Tous les utilisateurs
de Alle Benutzer
pt Todos os usuários
pl Wszyscy użytkownicy
ru Все пользователи
zh 所有用户
ja 全ユーザー
@@ Utente
en Current user
es Usuario actual
fr Utilisateur actuel
de Aktueller Benutzer
pt Usuário atual
pl Bieżący użytkownik
ru Текущий пользователь
zh 当前用户
ja 現在のユーザー
@@ Attività pianificata
en Scheduled task
es Tarea programada
fr Tâche planifiée
de Geplante Aufgabe
pt Tarefa agendada
pl Zaplanowane zadanie
ru Запланированная задача
zh 计划任务
ja タスク スケジューラ
@@ accede a tutti i siti
en can access all websites
es accede a todos los sitios web
fr accède à tous les sites
de Zugriff auf alle Websites
pt acessa todos os sites
pl ma dostęp do wszystkich stron
ru доступ ко всем сайтам
zh 可访问所有网站
ja すべてのサイトにアクセス
@@ permessi limitati
en limited permissions
es permisos limitados
fr autorisations limitées
de eingeschränkte Berechtigungen
pt permissões limitadas
pl ograniczone uprawnienia
ru ограниченные разрешения
zh 权限有限
ja 制限された権限
@@ non riesco a leggere che permessi chiede
en cannot read which permissions it asks for
es no puedo leer qué permisos pide
fr impossible de lire les autorisations demandées
de angeforderte Berechtigungen nicht lesbar
pt não consigo ler quais permissões ela pede
pl nie można odczytać żądanych uprawnień
ru не удаётся прочитать запрашиваемые разрешения
zh 无法读取它请求的权限
ja 要求される権限を読み取れません
@@ Che cos'è
en What it is
es Qué es
fr Présentation
de Was das ist
pt O que é
pl Co to jest
ru Что это
zh 这是什么
ja このプログラムについて
@@ Funziona su Windows 10 e 11 (anche a 32 bit), su Linux e sulle ultime due versioni di macOS (26 e 27).
en It runs on Windows 10 and 11 (32-bit too), on Linux and on the last two versions of macOS (26 and 27).
es Funciona en Windows 10 y 11 (también de 32 bits), en Linux y en las dos últimas versiones de macOS (26 y 27).
fr Il fonctionne sous Windows 10 et 11 (aussi en 32 bits), sous Linux et sur les deux dernières versions de macOS (26 et 27).
de Es läuft unter Windows 10 und 11 (auch mit 32 Bit), unter Linux und auf den letzten beiden macOS-Versionen (26 und 27).
pt Funciona no Windows 10 e 11 (também de 32 bits), no Linux e nas duas últimas versões do macOS (26 e 27).
pl Działa w systemach Windows 10 i 11 (także 32-bitowych), w Linuksie i w dwóch ostatnich wersjach macOS (26 i 27).
ru Работает в Windows 10 и 11 (в том числе 32-разрядных), в Linux и в двух последних версиях macOS (26 и 27).
zh 支持 Windows 10 和 11（包括 32 位）、Linux 以及最近两个版本的 macOS（26 和 27）。
ja Windows 10 と 11（32 ビット版を含む）、Linux、直近 2 バージョンの macOS（26 と 27）で動作します。
@@ Mio Antivirus controlla file, cartelle e interi dischi alla ricerca di minacce, isola quelle confermate, offre alcuni strumenti per tenere in ordine la sicurezza del computer. Non richiede registrazioni né chiavi.
en Mio Antivirus checks files, folders and whole disks for threats, isolates the confirmed ones and offers a few tools to keep your computer's security in order. No sign-up and no keys are needed.
es Mio Antivirus analiza archivos, carpetas y discos enteros en busca de amenazas, aísla las confirmadas y ofrece algunas herramientas para mantener en orden la seguridad del equipo. No requiere registro ni claves.
fr Mio Antivirus analyse fichiers, dossiers et disques entiers à la recherche de menaces, isole celles qui sont confirmées et propose quelques outils pour garder la sécurité de l'ordinateur en ordre. Aucune inscription ni clé n'est nécessaire.
de Mio Antivirus prüft Dateien, Ordner und ganze Laufwerke auf Bedrohungen, isoliert die bestätigten und bietet einige Werkzeuge, um die Sicherheit des Computers in Ordnung zu halten. Keine Registrierung und keine Schlüssel nötig.
pt O Mio Antivirus verifica arquivos, pastas e discos inteiros em busca de ameaças, isola as confirmadas e oferece algumas ferramentas para manter em ordem a segurança do computador. Não exige cadastro nem chaves.
pl Mio Antivirus sprawdza pliki, foldery i całe dyski w poszukiwaniu zagrożeń, izoluje potwierdzone i udostępnia kilka narzędzi do utrzymania porządku w bezpieczeństwie komputera. Nie wymaga rejestracji ani kluczy.
ru Mio Antivirus проверяет файлы, папки и целые диски на угрозы, изолирует подтверждённые и предлагает несколько инструментов, чтобы поддерживать безопасность компьютера в порядке. Регистрация и ключи не нужны.
zh Mio Antivirus 检查文件、文件夹和整个磁盘中的威胁，隔离已确认的威胁，并提供一些工具帮你维护电脑安全。无需注册，也无需任何密钥。
ja Mio Antivirus はファイル、フォルダー、ディスク全体を検査して脅威を探し、確認されたものを隔離し、パソコンのセキュリティを整えるツールもいくつか備えています。登録もキーも不要です。
@@ Home
en Home
es Inicio
fr Accueil
de Start
pt Início
pl Start
ru Главная
zh 主页
ja ホーム
@@ La schermata iniziale mostra lo stato del computer (protetto, aggiornamento necessario, file da controllare o protezione incompleta) e i pulsanti per le funzioni principali.
en The first screen shows the state of the computer (protected, update needed, files to check or incomplete protection) and the buttons for the main functions.
es La pantalla inicial muestra el estado del equipo (protegido, actualización necesaria, archivos por revisar o protección incompleta) y los botones de las funciones principales.
fr L'écran d'accueil montre l'état de l'ordinateur (protégé, mise à jour nécessaire, fichiers à vérifier ou protection incomplète) et les boutons des fonctions principales.
de Der Startbildschirm zeigt den Zustand des Computers (geschützt, Update nötig, Dateien zu prüfen oder unvollständiger Schutz) und die Schaltflächen für die wichtigsten Funktionen.
pt A tela inicial mostra o estado do computador (protegido, atualização necessária, arquivos para verificar ou proteção incompleta) e os botões das funções principais.
pl Ekran startowy pokazuje stan komputera (chroniony, wymagana aktualizacja, pliki do sprawdzenia lub niepełna ochrona) oraz przyciski głównych funkcji.
ru На главном экране показано состояние компьютера (защищён, нужно обновление, есть файлы для проверки или защита неполная) и кнопки основных функций.
zh 首页显示电脑状态（受保护、需要更新、有待检查的文件或保护不完整）以及主要功能的按钮。
ja 最初の画面には、パソコンの状態（保護されている、更新が必要、確認が必要なファイルがある、保護が不完全）と主な機能のボタンが表示されます。
@@ Se Windows segnala un problema con l'antivirus in tempo reale (quello che blocca i file mentre li apri) la schermata lo dice in rosso: un clic apre Sicurezza di Windows.
en If Windows reports a problem with the real-time antivirus (the one that blocks files as you open them), the screen says so in red: one click opens Windows Security.
es Si Windows indica un problema con el antivirus en tiempo real (el que bloquea los archivos al abrirlos), la pantalla lo dice en rojo: un clic abre Seguridad de Windows.
fr Si Windows signale un problème avec l'antivirus en temps réel (celui qui bloque les fichiers à l'ouverture), l'écran le dit en rouge : un clic ouvre Sécurité Windows.
de Meldet Windows ein Problem mit dem Echtzeit-Virenschutz (der Dateien beim Öffnen blockiert), zeigt der Bildschirm das in Rot: Ein Klick öffnet Windows-Sicherheit.
pt Se o Windows indicar um problema com o antivírus em tempo real (o que bloqueia os arquivos ao abri-los), a tela avisa em vermelho: um clique abre a Segurança do Windows.
pl Jeśli Windows zgłasza problem z antywirusem działającym w czasie rzeczywistym (tym, który blokuje pliki przy otwieraniu), ekran informuje o tym na czerwono: kliknięcie otwiera Zabezpieczenia Windows.
ru Если Windows сообщает о проблеме с антивирусом реального времени (тем, что блокирует файлы при открытии), экран показывает это красным: щелчок открывает «Безопасность Windows».
zh 如果 Windows 报告实时防病毒（打开文件时进行拦截的那个）出现问题，页面会以红色提示：单击即可打开 Windows 安全中心。
ja Windows がリアルタイム保護（ファイルを開くときにブロックする機能）の問題を報告した場合は、画面に赤く表示されます。クリックすると Windows セキュリティが開きます。
@@ Scansione
en Scan
es Análisis
fr Analyse
de Scan
pt Verificação
pl Skanowanie
ru Проверка
zh 扫描
ja スキャン
@@ Rapida: controlla le zone più a rischio, cioè download, desktop, cartelle temporanee, programmi che si avviano da soli e programmi in esecuzione.
en Quick: checks the areas most at risk, namely downloads, desktop, temporary folders, programs that start by themselves and running programs.
es Rápido: revisa las zonas de más riesgo, es decir, descargas, escritorio, carpetas temporales, programas que se inician solos y programas en ejecución.
fr Rapide : vérifie les zones les plus à risque, c'est-à-dire téléchargements, bureau, dossiers temporaires, programmes qui démarrent seuls et programmes en cours d'exécution.
de Schnell: prüft die gefährdetsten Bereiche, also Downloads, Desktop, temporäre Ordner, selbststartende und laufende Programme.
pt Rápida: verifica as áreas de maior risco, ou seja, downloads, área de trabalho, pastas temporárias, programas que iniciam sozinhos e programas em execução.
pl Szybkie: sprawdza najbardziej zagrożone miejsca, czyli pobrane pliki, pulpit, foldery tymczasowe, programy uruchamiające się same i programy działające.
ru Быстрая: проверяет самые уязвимые места — загрузки, рабочий стол, временные папки, самозапускающиеся и работающие программы.
zh 快速：检查风险最高的位置，即下载、桌面、临时文件夹、自启动程序和正在运行的程序。
ja クイック: 特に危険な場所（ダウンロード、デスクトップ、一時フォルダー、自動起動するプログラム、実行中のプログラム）を検査します。
@@ Dal tasto destro su un file, una cartella o un disco: "Scansiona con Mio Antivirus" (in Windows 11 sotto "Mostra altre opzioni").
en From the right-click menu on a file, folder or disk: "Scan with Mio Antivirus" (in Windows 11 under "Show more options").
es Con el botón derecho sobre un archivo, carpeta o disco: "Analizar con Mio Antivirus" (en Windows 11, dentro de "Mostrar más opciones").
fr Avec le clic droit sur un fichier, un dossier ou un disque : « Analyser avec Mio Antivirus » (sous Windows 11 dans « Afficher plus d'options »).
de Per Rechtsklick auf Datei, Ordner oder Laufwerk: „Mit Mio Antivirus scannen“ (unter Windows 11 bei „Weitere Optionen anzeigen“).
pt Pelo botão direito em um arquivo, pasta ou disco: "Verificar com Mio Antivirus" (no Windows 11 em "Mostrar mais opções").
pl Prawym przyciskiem myszy na pliku, folderze lub dysku: „Skanuj za pomocą Mio Antivirus” (w Windows 11 pod „Pokaż więcej opcji”).
ru Правой кнопкой по файлу, папке или диску: «Проверить с помощью Mio Antivirus» (в Windows 11 — в «Показать дополнительные параметры»).
zh 在文件、文件夹或磁盘上单击右键：“使用 Mio Antivirus 扫描”（Windows 11 中在“显示更多选项”下）。
ja ファイル、フォルダー、ドライブを右クリック: 「Mio Antivirus でスキャン」（Windows 11 では「その他のオプションを確認」の中）。
@@ Segnala anche i programmi potenzialmente indesiderati e i file con doppia estensione ingannevole.
en It also flags potentially unwanted programs and files with a deceptive double extension.
es También señala los programas potencialmente no deseados y los archivos con una doble extensión engañosa.
fr Signale aussi les programmes potentiellement indésirables et les fichiers à double extension trompeuse.
de Meldet auch potenziell unerwünschte Programme und Dateien mit irreführender doppelter Endung.
pt Também sinaliza programas potencialmente indesejados e arquivos com extensão dupla enganosa.
pl Zgłasza też programy potencjalnie niechciane i pliki ze zwodniczym podwójnym rozszerzeniem.
ru Также отмечает потенциально нежелательные программы и файлы с обманчивым двойным расширением.
zh 还会提示潜在不需要的程序和带有欺骗性双扩展名的文件。
ja 望ましくない可能性のあるプログラムや、紛らわしい二重拡張子のファイルも通知します。
@@ Più file vengono analizzati insieme e usando più metodi di controllo. Una barra mostra percentuale e tempo rimasto. Non viene esclusa nessuna cartella; si saltano solo i file che stanno nel cloud e non su questo computer (OneDrive "disponibile online"), per non scaricarli.
en Several files are analysed at once, using several checking methods. A bar shows the percentage and the time left. No folder is excluded; only files that are stored in the cloud and not on this computer (OneDrive "available online") are skipped, so they are not downloaded.
es Se analizan varios archivos a la vez, con varios métodos de control. Una barra muestra el porcentaje y el tiempo restante. No se excluye ninguna carpeta; solo se saltan los archivos que están en la nube y no en este equipo (OneDrive "disponible en línea"), para no descargarlos.
fr Plusieurs fichiers sont analysés en même temps, avec plusieurs méthodes de contrôle. Une barre indique le pourcentage et le temps restant. Aucun dossier n'est exclu ; seuls sont ignorés les fichiers stockés dans le cloud et non sur cet ordinateur (OneDrive « disponible en ligne »), pour ne pas les télécharger.
de Mehrere Dateien werden gleichzeitig und mit mehreren Prüfmethoden analysiert. Ein Balken zeigt Prozent und Restzeit. Kein Ordner wird ausgeschlossen; nur Dateien, die in der Cloud und nicht auf diesem Computer liegen (OneDrive „online verfügbar“), werden übersprungen, damit sie nicht heruntergeladen werden.
pt Vários arquivos são analisados ao mesmo tempo, usando vários métodos de controle. Uma barra mostra a porcentagem e o tempo restante. Nenhuma pasta é excluída; só são pulados os arquivos que estão na nuvem e não neste computador (OneDrive "disponível online"), para não baixá-los.
pl Kilka plików jest analizowanych jednocześnie, różnymi metodami. Pasek pokazuje procent i pozostały czas. Żaden folder nie jest pomijany; omijane są tylko pliki przechowywane w chmurze, a nie na tym komputerze (OneDrive „dostępne online”), żeby ich nie pobierać.
ru Несколько файлов анализируются одновременно разными методами. Полоса показывает проценты и оставшееся время. Ни одна папка не исключается; пропускаются только файлы, которые лежат в облаке, а не на этом компьютере (OneDrive «доступно в интернете»), чтобы не скачивать их.
zh 多个文件同时用多种方法分析。进度条显示百分比和剩余时间。不排除任何文件夹；只跳过仅存在云端、不在本机上的文件（OneDrive“联机可用”），以免下载它们。
ja 複数のファイルを複数の方法で同時に解析します。バーに進捗率と残り時間が表示されます。除外するフォルダーはありません。このパソコンではなくクラウドにだけあるファイル（OneDrive の「オンラインで利用可能」）は、ダウンロードしないようにスキップします。
@@ Per non far controllare due volte la stessa cosa, l'installazione chiede alla protezione di Windows di non ricontrollare i file che il motore principale legge (vale solo per quel programma): quando li apri o li avvii tu, li controlla come sempre. La disinstallazione rimette tutto com'era. Se la protezione di Windows non è attiva non c'è niente da chiedere.
en So that the same thing is not checked twice, the installation asks Windows protection not to re-check the files that the main engine reads (this applies to that program only): when you open or run them yourself, Windows checks them as usual. Uninstalling puts everything back. If Windows protection is not active there is nothing to ask.
es Para no revisar dos veces lo mismo, la instalación pide a la protección de Windows que no vuelva a revisar los archivos que lee el motor principal (solo vale para ese programa): cuando tú los abres o ejecutas, Windows los revisa como siempre. La desinstalación lo deja todo como estaba. Si la protección de Windows no está activa, no hay nada que pedir.
fr Pour ne pas vérifier deux fois la même chose, l'installation demande à la protection Windows de ne pas revérifier les fichiers que lit le moteur principal (cela ne concerne que ce programme) : quand vous les ouvrez ou les lancez, Windows les contrôle comme d'habitude. La désinstallation remet tout en l'état. Si la protection Windows n'est pas active, il n'y a rien à demander.
de Damit nicht zweimal dasselbe geprüft wird, bittet die Installation den Windows-Schutz, die von der Haupt-Engine gelesenen Dateien nicht erneut zu prüfen (gilt nur für dieses Programm): Wenn du sie selbst öffnest oder startest, prüft Windows sie wie gewohnt. Die Deinstallation stellt alles wieder her. Ist der Windows-Schutz nicht aktiv, gibt es nichts zu beantragen.
pt Para não verificar duas vezes a mesma coisa, a instalação pede à proteção do Windows que não verifique de novo os arquivos lidos pelo motor principal (vale só para esse programa): quando você os abre ou executa, o Windows os verifica como sempre. A desinstalação deixa tudo como antes. Se a proteção do Windows não estiver ativa, não há nada a pedir.
pl Aby nie sprawdzać dwa razy tego samego, instalacja prosi ochronę Windows, by nie sprawdzała ponownie plików czytanych przez główny silnik (dotyczy tylko tego programu): gdy sam je otwierasz lub uruchamiasz, Windows sprawdza je jak zwykle. Odinstalowanie przywraca wszystko do poprzedniego stanu. Jeśli ochrona Windows nie jest aktywna, nie ma o co prosić.
ru Чтобы не проверять одно и то же дважды, при установке защиту Windows просят не проверять повторно файлы, которые читает основной движок (только для этой программы): когда вы открываете или запускаете их сами, Windows проверяет их как обычно. Удаление программы возвращает всё как было. Если защита Windows не активна, просить не о чем.
zh 为避免同一内容检查两次，安装时会请 Windows 保护不再复查主引擎读取的文件（仅针对该程序）：当你自己打开或运行它们时，Windows 照常检查。卸载后一切恢复原状。如果 Windows 保护未启用，则无需请求。
ja 同じものを二重に検査しないよう、インストール時に Windows の保護に、メインエンジンが読むファイルを再検査しないよう依頼します（このプログラムに限ります）。自分で開いたり実行したりするときは、Windows がいつもどおり検査します。アンインストールすれば元に戻ります。Windows の保護が無効なら依頼は不要です。
@@ Per andare veloce: i file di Windows e di Microsoft con firma valida vengono riconosciuti chiedendolo a Windows, senza farli passare dai motori (la firma garantisce che sono identici agli originali); il secondo motore guarda solo programmi, script e documenti senza una firma valida (sugli altri il suo allarme verrebbe scartato comunque); non si rianalizzano i file rimasti identici: se un file viene modificato o infettato torna a essere controllato, gli elenchi di minacce vengono riconfrontati ogni volta e ogni 30 giorni il motore rianalizza tutto. Foto, video, musica e file molto grandi non vengono analizzati.
en To be fast: Windows and Microsoft files with a valid signature are recognised by asking Windows, without running them through the engines (the signature guarantees they are identical to the originals); the second engine only looks at programs, scripts and documents without a valid signature (on the others its alarm would be discarded anyway); files that have not changed are not analysed again: if a file is modified or infected it gets checked again, the threat lists are compared every time and every 30 days the engine re-analyses everything. Photos, videos, music and very large files are not analysed.
es Para ir rápido: los archivos de Windows y de Microsoft con firma válida se reconocen preguntando a Windows, sin pasarlos por los motores (la firma garantiza que son idénticos a los originales); el segundo motor solo mira programas, scripts y documentos sin firma válida (en los demás su alarma se descartaría de todos modos); no se vuelven a analizar los archivos que no han cambiado: si un archivo se modifica o se infecta, se revisa de nuevo; las listas de amenazas se comparan cada vez y cada 30 días el motor lo vuelve a analizar todo. No se analizan fotos, vídeos, música ni archivos muy grandes.
fr Pour aller vite : les fichiers Windows et Microsoft à signature valide sont reconnus en interrogeant Windows, sans passer par les moteurs (la signature garantit qu'ils sont identiques aux originaux) ; le second moteur n'examine que les programmes, scripts et documents sans signature valide (sur les autres son alerte serait de toute façon écartée) ; les fichiers inchangés ne sont pas réanalysés : si un fichier est modifié ou infecté, il est de nouveau contrôlé, les listes de menaces sont comparées à chaque fois et tous les 30 jours le moteur réanalyse tout. Photos, vidéos, musique et fichiers très volumineux ne sont pas analysés.
de Für Tempo: Windows- und Microsoft-Dateien mit gültiger Signatur werden durch Nachfrage bei Windows erkannt, ohne die Engines zu durchlaufen (die Signatur garantiert, dass sie den Originalen entsprechen); die zweite Engine prüft nur Programme, Skripte und Dokumente ohne gültige Signatur (bei den anderen würde ihr Alarm ohnehin verworfen); unveränderte Dateien werden nicht erneut analysiert: Wird eine Datei geändert oder infiziert, wird sie wieder geprüft, die Bedrohungslisten werden jedes Mal abgeglichen und alle 30 Tage analysiert die Engine alles neu. Fotos, Videos, Musik und sehr große Dateien werden nicht analysiert.
pt Para ser rápido: os arquivos do Windows e da Microsoft com assinatura válida são reconhecidos perguntando ao Windows, sem passar pelos motores (a assinatura garante que são idênticos aos originais); o segundo motor olha apenas programas, scripts e documentos sem assinatura válida (nos outros o alarme dele seria descartado de qualquer forma); arquivos que não mudaram não são analisados de novo: se um arquivo for modificado ou infectado, volta a ser verificado, as listas de ameaças são comparadas sempre e a cada 30 dias o motor reanalisa tudo. Fotos, vídeos, músicas e arquivos muito grandes não são analisados.
pl Dla szybkości: pliki Windows i Microsoft z ważnym podpisem są rozpoznawane przez zapytanie systemu, bez przepuszczania ich przez silniki (podpis gwarantuje, że są identyczne z oryginałami); drugi silnik sprawdza tylko programy, skrypty i dokumenty bez ważnego podpisu (w pozostałych jego alarm i tak byłby odrzucony); niezmienione pliki nie są analizowane ponownie: jeśli plik zostanie zmieniony lub zainfekowany, jest sprawdzany od nowa, listy zagrożeń porównywane są za każdym razem, a co 30 dni silnik analizuje wszystko od nowa. Zdjęcia, filmy, muzyka i bardzo duże pliki nie są analizowane.
ru Чтобы работать быстро: файлы Windows и Microsoft с действительной подписью распознаются запросом к Windows, без прогона через движки (подпись гарантирует, что они идентичны оригиналам); второй движок смотрит только программы, скрипты и документы без действительной подписи (по остальным его тревога всё равно отбрасывалась бы); неизменённые файлы не анализируются повторно: если файл изменён или заражён, он проверяется снова, списки угроз сверяются каждый раз, а каждые 30 дней движок всё анализирует заново. Фото, видео, музыка и очень большие файлы не анализируются.
zh 为提高速度：带有效签名的 Windows 和 Microsoft 文件通过询问 Windows 识别，不经过引擎（签名保证它们与原版一致）；第二引擎只检查没有有效签名的程序、脚本和文档（其他文件上的报警本来也会被忽略）；未改变的文件不会重复分析：文件一旦被修改或感染会重新检查，威胁列表每次都会比对，每 30 天引擎会全部重新分析一次。照片、视频、音乐和超大文件不分析。
ja 高速化のため、有効な署名を持つ Windows と Microsoft のファイルは Windows に問い合わせて判定し、エンジンには通しません（署名により原本と同一であることが保証されます）。第2エンジンは有効な署名のないプログラム、スクリプト、文書だけを調べます（他のファイルでの警告はどのみち破棄されます）。変更のないファイルは再解析しません。変更や感染があれば再び検査し、脅威リストは毎回照合し、30日ごとにエンジンがすべてを再解析します。写真、動画、音楽、非常に大きなファイルは解析しません。
@@ Controlli automatici
en Automatic checks
es Controles automáticos
fr Contrôles automatiques
de Automatische Prüfungen
pt Verificações automáticas
pl Automatyczne kontrole
ru Автоматические проверки
zh 自动检查
ja 自動チェック
@@ Download e Desktop: programmi, script, archivi e documenti nuovi vengono controllati appena arrivano, con un avviso se qualcosa non va. Il controllo avviene dopo l'arrivo e non impedisce di aprire il file nel frattempo.
en Downloads and Desktop: new programs, scripts, archives and documents are checked as soon as they arrive, with a warning if something is wrong. The check happens after the file arrives and does not stop you opening it in the meantime.
es Descargas y Escritorio: los programas, scripts, archivos comprimidos y documentos nuevos se revisan en cuanto llegan, con un aviso si algo va mal. La revisión ocurre después de la llegada y no impide abrir el archivo mientras tanto.
fr Téléchargements et Bureau : les nouveaux programmes, scripts, archives et documents sont vérifiés dès leur arrivée, avec une alerte si quelque chose ne va pas. La vérification a lieu après l'arrivée et n'empêche pas d'ouvrir le fichier entre-temps.
de Downloads und Desktop: neue Programme, Skripte, Archive und Dokumente werden geprüft, sobald sie ankommen, mit einer Warnung, wenn etwas nicht stimmt. Die Prüfung erfolgt nach dem Eintreffen und verhindert nicht, die Datei inzwischen zu öffnen.
pt Downloads e Área de Trabalho: programas, scripts, arquivos compactados e documentos novos são verificados assim que chegam, com um aviso se algo estiver errado. A verificação acontece depois da chegada e não impede abrir o arquivo nesse meio-tempo.
pl Pobrane i Pulpit: nowe programy, skrypty, archiwa i dokumenty są sprawdzane, gdy tylko się pojawią, z ostrzeżeniem, jeśli coś jest nie tak. Kontrola następuje po pojawieniu się pliku i nie przeszkadza w jego otwarciu w międzyczasie.
ru Загрузки и рабочий стол: новые программы, скрипты, архивы и документы проверяются сразу после появления, с предупреждением, если что-то не так. Проверка идёт после появления файла и не мешает открыть его тем временем.
zh 下载和桌面：新出现的程序、脚本、压缩包和文档会立即检查，有问题时发出提醒。检查在文件到达后进行，期间不会阻止你打开它。
ja ダウンロードとデスクトップ: 新しいプログラム、スクリプト、圧縮ファイル、文書は届き次第検査し、問題があれば知らせます。検査は到着後に行われ、その間にファイルを開くことは妨げません。
@@ Programmi appena avviati: se parte un programma senza firma digitale riconosciuta e mai controllato prima, viene analizzato subito; se è una minaccia viene chiuso e messo in quarantena. Il controllo avviene pochi secondi dopo l'avvio, non prima. Con un gioco o un video a schermo intero l'analisi completa aspetta che tu abbia finito.
en Newly started programs: if a program without a recognised digital signature that was never checked before starts, it is analysed right away; if it is a threat it is closed and quarantined. The check happens a few seconds after it starts, not before. With a full-screen game or video the full analysis waits until you have finished.
es Programas recién iniciados: si arranca un programa sin firma digital reconocida y nunca revisado antes, se analiza de inmediato; si es una amenaza, se cierra y se pone en cuarentena. La revisión ocurre unos segundos después del inicio, no antes. Con un juego o un vídeo a pantalla completa, el análisis completo espera a que termines.
fr Programmes qui viennent de démarrer : si un programme sans signature numérique reconnue et jamais vérifié se lance, il est analysé immédiatement ; si c'est une menace, il est fermé et mis en quarantaine. La vérification a lieu quelques secondes après le démarrage, pas avant. Avec un jeu ou une vidéo en plein écran, l'analyse complète attend que vous ayez fini.
de Gerade gestartete Programme: Startet ein Programm ohne anerkannte digitale Signatur, das noch nie geprüft wurde, wird es sofort analysiert; ist es eine Bedrohung, wird es beendet und in Quarantäne verschoben. Die Prüfung erfolgt wenige Sekunden nach dem Start, nicht vorher. Bei einem Spiel oder Video im Vollbild wartet die vollständige Analyse, bis du fertig bist.
pt Programas recém-iniciados: se um programa sem assinatura digital reconhecida e nunca verificado for iniciado, ele é analisado na hora; se for uma ameaça, é fechado e colocado em quarentena. A verificação ocorre alguns segundos depois do início, não antes. Com um jogo ou vídeo em tela cheia, a análise completa espera você terminar.
pl Świeżo uruchomione programy: jeśli startuje program bez rozpoznanego podpisu cyfrowego, nigdy wcześniej niesprawdzony, jest od razu analizowany; jeśli to zagrożenie, zostaje zamknięty i przeniesiony do kwarantanny. Kontrola następuje kilka sekund po uruchomieniu, nie przed nim. Przy grze lub filmie na pełnym ekranie pełna analiza czeka, aż skończysz.
ru Только что запущенные программы: если запускается программа без признанной цифровой подписи и ранее не проверенная, она анализируется сразу; если это угроза, она закрывается и помещается в карантин. Проверка идёт через несколько секунд после запуска, а не до него. Во время игры или видео на весь экран полный анализ ждёт, пока вы закончите.
zh 刚启动的程序：如果启动了一个没有受认可数字签名且从未检查过的程序，会立即分析；若是威胁，会被关闭并隔离。检查在启动几秒后进行，而非之前。全屏游戏或视频时，完整分析会等你结束。
ja 起動直後のプログラム: 認められたデジタル署名がなく、一度も検査していないプログラムが起動すると、すぐに解析します。脅威なら終了して隔離します。検査は起動の数秒後で、起動前ではありません。全画面のゲームや動画の間は、完全な解析は終わるまで待ちます。
@@ Avvio di Windows: se qualcosa si aggiunge ai programmi che partono da soli (registro, cartella Esecuzione automatica, attività pianificate) ricevi un avviso. Se non è firmato puoi disattivarlo con un pulsante, e riattivarlo quando vuoi da Strumenti, Programmi all'avvio.
en Windows startup: if something adds itself to the programs that start by themselves (registry, Startup folder, scheduled tasks) you get a warning. If it is not signed you can disable it with one button, and enable it again whenever you like from Tools, Startup programs.
es Inicio de Windows: si algo se añade a los programas que se inician solos (registro, carpeta Inicio, tareas programadas), recibes un aviso. Si no está firmado, puedes desactivarlo con un botón y reactivarlo cuando quieras en Herramientas, Programas de inicio.
fr Démarrage de Windows : si quelque chose s'ajoute aux programmes qui démarrent seuls (registre, dossier Démarrage, tâches planifiées), vous êtes averti. S'il n'est pas signé, vous pouvez le désactiver d'un bouton, et le réactiver quand vous voulez depuis Outils, Programmes au démarrage.
de Windows-Start: Trägt sich etwas in die selbststartenden Programme ein (Registrierung, Autostart-Ordner, geplante Aufgaben), erhältst du eine Warnung. Ist es nicht signiert, kannst du es per Knopfdruck deaktivieren und jederzeit unter Werkzeuge, Autostart-Programme wieder aktivieren.
pt Inicialização do Windows: se algo se adicionar aos programas que iniciam sozinhos (registro, pasta Inicializar, tarefas agendadas), você recebe um aviso. Se não for assinado, pode desativá-lo com um botão e reativá-lo quando quiser em Ferramentas, Programas de inicialização.
pl Start systemu Windows: jeśli coś doda się do programów uruchamiających się samoczynnie (rejestr, folder Autostart, zaplanowane zadania), dostaniesz ostrzeżenie. Jeśli nie jest podpisane, możesz je wyłączyć jednym przyciskiem i włączyć ponownie, kiedy chcesz, w Narzędzia, Programy startowe.
ru Запуск Windows: если что-то добавляется в самозапускающиеся программы (реестр, папка «Автозагрузка», запланированные задачи), вы получите предупреждение. Если оно не подписано, его можно отключить одной кнопкой и включить снова когда угодно: «Инструменты», «Автозагрузка».
zh Windows 启动：如果有东西加入开机自启动（注册表、启动文件夹、计划任务），你会收到提醒。若未签名，可一键禁用，并随时在“工具”的“启动项”中重新启用。
ja Windows の起動: 自動起動するプログラム（レジストリ、スタートアップ フォルダー、タスク）に何かが追加されると通知します。署名がなければボタン1つで無効にでき、「ツール」の「スタートアップ」でいつでも再び有効にできます。
@@ Estensioni del browser: quando ne compare una nuova ti dice cosa può fare e, se non l'hai aggiunta tu, come rimuoverla.
en Browser extensions: when a new one appears it tells you what it can do and, if you did not add it, how to remove it.
es Extensiones del navegador: cuando aparece una nueva te dice qué puede hacer y, si no la has añadido tú, cómo quitarla.
fr Extensions du navigateur : quand une nouvelle apparaît, il indique ce qu'elle peut faire et, si vous ne l'avez pas ajoutée, comment la supprimer.
de Browser-Erweiterungen: Taucht eine neue auf, sagt es dir, was sie darf und, falls du sie nicht hinzugefügt hast, wie du sie entfernst.
pt Extensões do navegador: quando aparece uma nova, ele diz o que ela pode fazer e, se você não a adicionou, como removê-la.
pl Rozszerzenia przeglądarki: gdy pojawi się nowe, program powie, co potrafi, a jeśli to nie ty je dodałeś, jak je usunąć.
ru Расширения браузера: когда появляется новое, программа сообщает, что оно умеет, и, если его добавили не вы, как его удалить.
zh 浏览器扩展：出现新扩展时会告诉你它能做什么；如果不是你添加的，还会说明如何删除。
ja ブラウザー拡張機能: 新しいものが現れると、何ができるかを伝え、自分で追加していない場合は削除方法を案内します。
@@ Chiavette e dischi USB: quando ne colleghi uno, ti propone la scansione.
en USB sticks and drives: when you plug one in, it offers to scan it.
es Memorias y discos USB: cuando conectas uno, te propone analizarlo.
fr Clés et disques USB : quand vous en branchez un, il propose de l'analyser.
de USB-Sticks und -Laufwerke: Wenn du eines anschließt, wird ein Scan angeboten.
pt Pendrives e discos USB: quando você conecta um, ele propõe a verificação.
pl Pendrive'y i dyski USB: po podłączeniu proponuje skanowanie.
ru Флешки и USB-диски: при подключении предлагается проверка.
zh U 盘和移动硬盘：插入时会提议扫描。
ja USB メモリーとドライブ: 接続するとスキャンを提案します。
@@ Scansione rapida settimanale: parte se da una settimana non ne fai una, quando non usi il computer da qualche minuto (dopo dieci giorni anche se lo stai usando), mai con un programma a schermo intero. Se la fermi, se ne riparla la settimana dopo.
en Weekly quick scan: starts if you have not run one for a week, when you have not used the computer for a few minutes (after ten days even while you are using it), never with a full-screen program. If you stop it, it will come up again the following week.
es Análisis rápido semanal: se inicia si hace una semana que no haces uno, cuando llevas unos minutos sin usar el equipo (después de diez días, incluso si lo estás usando), nunca con un programa a pantalla completa. Si lo detienes, se volverá a proponer la semana siguiente.
fr Analyse rapide hebdomadaire : elle démarre si vous n'en avez pas fait depuis une semaine, quand vous n'utilisez pas l'ordinateur depuis quelques minutes (après dix jours même si vous l'utilisez), jamais avec un programme en plein écran. Si vous l'arrêtez, elle sera reproposée la semaine suivante.
de Wöchentlicher Schnellscan: startet, wenn seit einer Woche keiner lief, sobald du den Computer einige Minuten nicht benutzt (nach zehn Tagen auch während der Nutzung), nie bei einem Programm im Vollbild. Stoppst du ihn, wird er in der Woche darauf erneut angeboten.
pt Verificação rápida semanal: começa se há uma semana você não faz uma, quando o computador está sem uso há alguns minutos (depois de dez dias mesmo durante o uso), nunca com um programa em tela cheia. Se você a parar, ela volta a ser proposta na semana seguinte.
pl Cotygodniowe szybkie skanowanie: uruchamia się, jeśli od tygodnia żadnego nie było, gdy przez kilka minut nie używasz komputera (po dziesięciu dniach także podczas pracy), nigdy przy programie na pełnym ekranie. Jeśli je zatrzymasz, wróci za tydzień.
ru Еженедельная быстрая проверка: запускается, если за неделю не было ни одной, когда вы несколько минут не пользуетесь компьютером (после десяти дней — даже во время работы), никогда при программе на весь экран. Если остановить её, она вернётся через неделю.
zh 每周快速扫描：如果一周没扫描过，在你几分钟未使用电脑时启动（超过十天即使正在使用也会启动），全屏程序运行时绝不启动。如果你停止它，下周再提醒。
ja 週1回のクイックスキャン: 1週間スキャンしていない場合、数分間パソコンを使っていないときに開始します（10日を過ぎると使用中でも開始）。全画面プログラムの実行中は開始しません。停止すると翌週に改めて実行します。
@@ La prima volta le due guardie (avvio ed estensioni) prendono solo nota di quello che c'è già: avvisano per le novità. Per ricontrollare tutto ciò che c'è già usa la scansione rapida e gli Strumenti.
en The first time, the two guards (startup and extensions) only take note of what is already there: they warn you about new things. To re-check everything that is already there use the quick scan and the Tools.
es La primera vez las dos vigilancias (inicio y extensiones) solo toman nota de lo que ya hay: avisan de las novedades. Para volver a revisar todo lo que ya está, usa el análisis rápido y las Herramientas.
fr La première fois, les deux gardes (démarrage et extensions) se contentent de noter ce qui existe déjà : elles signalent les nouveautés. Pour revérifier tout ce qui est déjà là, utilisez l'analyse rapide et les Outils.
de Beim ersten Mal merken sich die beiden Wächter (Autostart und Erweiterungen) nur, was schon da ist: Gewarnt wird bei Neuem. Um alles Vorhandene erneut zu prüfen, nutze den Schnellscan und die Werkzeuge.
pt Na primeira vez, os dois vigias (inicialização e extensões) apenas anotam o que já existe: avisam sobre novidades. Para verificar de novo tudo o que já existe, use a verificação rápida e as Ferramentas.
pl Za pierwszym razem obaj strażnicy (autostart i rozszerzenia) tylko zapisują to, co już jest: ostrzegają o nowościach. Aby ponownie sprawdzić wszystko, co już istnieje, użyj szybkiego skanowania i Narzędzi.
ru В первый раз оба контроля (автозагрузка и расширения) лишь запоминают то, что уже есть: предупреждают о новом. Чтобы перепроверить всё имеющееся, используйте быструю проверку и «Инструменты».
zh 首次运行时，两个守护（启动项和扩展）只记录已有内容：只对新增内容发出提醒。要重新检查已有的全部内容，请使用快速扫描和“工具”。
ja 初回は2つの監視（スタートアップと拡張機能）は既存の内容を記録するだけで、新しいものがあれば通知します。既存のものをすべて再確認するには、クイックスキャンと「ツール」を使ってください。
@@ Lingua
en Language
es Idioma
fr Langue
de Sprache
pt Idioma
pl Język
ru Язык
zh 语言
ja 言語
@@ Il programma parla italiano, inglese, spagnolo, francese, tedesco, portoghese, polacco, russo, cinese e giapponese. La scegli durante l'installazione e la cambi quando vuoi da Strumenti, in alto a destra: il programma si riavvia in un attimo nella lingua scelta.
en The program speaks Italian, English, Spanish, French, German, Portuguese, Polish, Russian, Chinese and Japanese. You choose the language during installation and can change it at any time from Tools, at the top right: the program restarts in a moment in the chosen language.
es El programa habla italiano, inglés, español, francés, alemán, portugués, polaco, ruso, chino y japonés. Lo eliges durante la instalación y puedes cambiarlo cuando quieras en Herramientas, arriba a la derecha: el programa se reinicia en un momento en el idioma elegido.
fr Le programme parle italien, anglais, espagnol, français, allemand, portugais, polonais, russe, chinois et japonais. Vous choisissez la langue à l'installation et pouvez la changer à tout moment dans Outils, en haut à droite : le programme redémarre en un instant dans la langue choisie.
de Das Programm spricht Italienisch, Englisch, Spanisch, Französisch, Deutsch, Portugiesisch, Polnisch, Russisch, Chinesisch und Japanisch. Du wählst die Sprache bei der Installation und kannst sie jederzeit unter Werkzeuge oben rechts ändern: Das Programm startet in einem Moment in der gewählten Sprache neu.
pt O programa fala italiano, inglês, espanhol, francês, alemão, português, polonês, russo, chinês e japonês. Você escolhe o idioma na instalação e pode trocá-lo quando quiser em Ferramentas, no canto superior direito: o programa reinicia num instante no idioma escolhido.
pl Program mówi po włosku, angielsku, hiszpańsku, francusku, niemiecku, portugalsku, polsku, rosyjsku, chińsku i japońsku. Język wybierasz podczas instalacji i możesz go zmienić w każdej chwili w Narzędziach, w prawym górnym rogu: program w chwilę uruchomi się ponownie w wybranym języku.
ru Программа говорит на итальянском, английском, испанском, французском, немецком, португальском, польском, русском, китайском и японском. Язык выбирается при установке, и его можно сменить в любой момент в «Инструментах», справа вверху: программа за мгновение перезапустится на выбранном языке.
zh 程序支持意大利语、英语、西班牙语、法语、德语、葡萄牙语、波兰语、俄语、中文和日语。安装时选择语言，之后可随时在“工具”右上角更改：程序会立即以所选语言重新启动。
ja このプログラムはイタリア語、英語、スペイン語、フランス語、ドイツ語、ポルトガル語、ポーランド語、ロシア語、中国語、日本語に対応しています。言語はインストール時に選び、「ツール」の右上でいつでも変更できます。選んだ言語でプログラムがすぐに再起動します。
@@ Il registro e le segnalazioni restano in italiano, la lingua del creatore del programma.
en The log and the reports stay in Italian, the language of the program's creator.
es El registro y los informes quedan en italiano, el idioma del creador del programa.
fr Le journal et les signalements restent en italien, la langue du créateur du programme.
de Protokoll und Berichte bleiben auf Italienisch, der Sprache des Programmentwicklers.
pt O registro e os relatos continuam em italiano, o idioma do criador do programa.
pl Dziennik i zgłoszenia pozostają po włosku, w języku twórcy programu.
ru Журнал и отчёты остаются на итальянском — языке автора программы.
zh 日志和反馈报告保持意大利语，即程序作者的语言。
ja ログとレポートは、作者の言語であるイタリア語のままです。
@@ Quando lavora
en When it works
es Cuándo trabaja
fr Quand il travaille
de Wann es arbeitet
pt Quando ele trabalha
pl Kiedy pracuje
ru Когда работает
zh 何时工作
ja 動作するタイミング
@@ Si avvia con Windows come icona vicino all'orologio; la finestra si apre solo se la apri tu.
en It starts with Windows as an icon next to the clock; the window opens only if you open it.
es Se inicia con Windows como un icono junto al reloj; la ventana se abre solo si la abres tú.
fr Il démarre avec Windows sous forme d'icône près de l'horloge ; la fenêtre ne s'ouvre que si vous l'ouvrez.
de Es startet mit Windows als Symbol neben der Uhr; das Fenster öffnet sich nur, wenn du es öffnest.
pt Inicia junto com o Windows como um ícone perto do relógio; a janela só abre se você a abrir.
pl Uruchamia się razem z Windows jako ikona obok zegara; okno otwiera się tylko, gdy sam je otworzysz.
ru Запускается вместе с Windows в виде значка рядом с часами; окно открывается, только если вы сами его откроете.
zh 随 Windows 启动，以时钟旁的图标形式运行；只有你打开时才显示窗口。
ja Windows と一緒に起動し、時計の横のアイコンになります。ウィンドウは自分で開いたときだけ表示されます。
@@ Ferma interrompe la scansione. Dopo un arresto, la scansione successiva può impiegare qualche decina di secondi a partire, perché il motore viene ricaricato.
en Stop interrupts the scan. After stopping, the next scan may take a few tens of seconds to start, because the engine is reloaded.
es Detener interrumpe el análisis. Tras detenerlo, el siguiente análisis puede tardar unas decenas de segundos en empezar, porque el motor se vuelve a cargar.
fr Arrêter interrompt l'analyse. Après un arrêt, l'analyse suivante peut mettre quelques dizaines de secondes à démarrer, car le moteur est rechargé.
de Stoppen bricht den Scan ab. Danach kann der nächste Scan einige Dutzend Sekunden brauchen, bis er startet, weil die Engine neu geladen wird.
pt Parar interrompe a verificação. Depois de parar, a próxima verificação pode levar algumas dezenas de segundos para começar, porque o motor é recarregado.
pl Zatrzymaj przerywa skanowanie. Po zatrzymaniu następne skanowanie może startować kilkadziesiąt sekund, bo silnik jest ładowany od nowa.
ru «Остановить» прерывает проверку. После остановки следующая проверка может начаться через несколько десятков секунд, потому что движок загружается заново.
zh “停止”会中断扫描。停止后，下一次扫描可能需要几十秒才能开始，因为引擎需要重新加载。
ja 「停止」でスキャンを中断します。停止後は、エンジンを読み込み直すため、次のスキャンの開始に数十秒かかることがあります。
@@ Quarantena e falsi allarmi
en Quarantine and false alarms
es Cuarentena y falsas alarmas
fr Quarantaine et fausses alertes
de Quarantäne und Fehlalarme
pt Quarentena e falsos alarmes
pl Kwarantanna i fałszywe alarmy
ru Карантин и ложные срабатывания
zh 隔离与误报
ja 隔離と誤検出
@@ Una minaccia confermata viene spostata in quarantena: è isolata e non può essere avviata. Dalla finestra Quarantena puoi ripristinarla o eliminarla.
en A confirmed threat is moved to quarantine: it is isolated and cannot be run. From the Quarantine window you can restore it or delete it.
es Una amenaza confirmada se mueve a cuarentena: queda aislada y no se puede ejecutar. Desde la ventana Cuarentena puedes restaurarla o eliminarla.
fr Une menace confirmée est placée en quarantaine : elle est isolée et ne peut pas être lancée. Depuis la fenêtre Quarantaine, vous pouvez la restaurer ou la supprimer.
de Eine bestätigte Bedrohung wird in die Quarantäne verschoben: Sie ist isoliert und kann nicht gestartet werden. Im Quarantäne-Fenster kannst du sie wiederherstellen oder löschen.
pt Uma ameaça confirmada é movida para a quarentena: fica isolada e não pode ser executada. Na janela Quarentena você pode restaurá-la ou excluí-la.
pl Potwierdzone zagrożenie trafia do kwarantanny: jest izolowane i nie można go uruchomić. W oknie Kwarantanna możesz je przywrócić lub usunąć.
ru Подтверждённая угроза перемещается в карантин: она изолирована и не может запуститься. В окне «Карантин» её можно восстановить или удалить.
zh 已确认的威胁会移入隔离区：它被隔离，无法运行。可在“隔离区”窗口中还原或删除。
ja 確認された脅威は隔離に移され、分離されて実行できなくなります。「隔離」ウィンドウで復元または削除できます。
@@ Per non fare danni, alcune cose vengono solo segnalate in File sospetti, senza spostarle: i file di Windows o con firma digitale valida indicati come minaccia dalle firme ufficiali del motore, i programmi potenzialmente indesiderati, i nomi ingannevoli e le segnalazioni meno sicure su programmi già installati.
en To avoid damage, some things are only listed in Suspicious files, without moving them: Windows files or files with a valid digital signature flagged as a threat by the engine's official signatures, potentially unwanted programs, deceptive names and less certain detections on already installed programs.
es Para no causar daños, algunas cosas solo se señalan en Archivos sospechosos, sin moverlas: los archivos de Windows o con firma digital válida que las firmas oficiales del motor marcan como amenaza, los programas potencialmente no deseados, los nombres engañosos y las detecciones menos seguras en programas ya instalados.
fr Pour éviter les dégâts, certaines choses sont seulement signalées dans Fichiers suspects, sans être déplacées : les fichiers Windows ou à signature numérique valide désignés comme menace par les signatures officielles du moteur, les programmes potentiellement indésirables, les noms trompeurs et les détections moins sûres sur des programmes déjà installés.
de Um keinen Schaden anzurichten, werden manche Dinge nur unter Verdächtige Dateien gemeldet, ohne sie zu verschieben: Windows-Dateien oder Dateien mit gültiger digitaler Signatur, die die offiziellen Signaturen der Engine als Bedrohung einstufen, potenziell unerwünschte Programme, irreführende Namen und weniger sichere Treffer bei bereits installierten Programmen.
pt Para não causar danos, algumas coisas são apenas sinalizadas em Arquivos suspeitos, sem serem movidas: arquivos do Windows ou com assinatura digital válida apontados como ameaça pelas assinaturas oficiais do motor, programas potencialmente indesejados, nomes enganosos e detecções menos certas em programas já instalados.
pl Aby nie narobić szkód, niektóre rzeczy są tylko zgłaszane w Podejrzanych plikach, bez przenoszenia: pliki Windows lub z ważnym podpisem cyfrowym wskazane jako zagrożenie przez oficjalne sygnatury silnika, programy potencjalnie niechciane, zwodnicze nazwy i mniej pewne wykrycia w już zainstalowanych programach.
ru Чтобы не навредить, кое-что только отмечается в «Подозрительных файлах» без перемещения: файлы Windows или файлы с действительной цифровой подписью, которые официальные сигнатуры движка считают угрозой, потенциально нежелательные программы, обманчивые имена и менее достоверные срабатывания на уже установленных программах.
zh 为避免造成损害，有些内容只列在“可疑文件”中而不移动：被引擎官方特征判为威胁的 Windows 文件或带有效数字签名的文件、潜在不需要的程序、欺骗性的名称，以及对已安装程序把握较低的检测结果。
ja 被害を避けるため、一部は移動せず「不審なファイル」に表示するだけです: エンジンの公式定義が脅威と判定した Windows のファイルや有効なデジタル署名のあるファイル、望ましくない可能性のあるプログラム、紛らわしい名前、インストール済みプログラムに対する確度の低い検出。
@@ Anche il secondo motore è prudente: mette in quarantena solo file non firmati in Download, Desktop o cartelle temporanee; sui programmi installati si limita a segnalare.
en The second engine is cautious too: it quarantines only unsigned files in Downloads, Desktop or temporary folders; on installed programs it only flags them.
es El segundo motor también es prudente: solo pone en cuarentena archivos sin firma en Descargas, Escritorio o carpetas temporales; en los programas instalados se limita a señalar.
fr Le second moteur est prudent lui aussi : il ne met en quarantaine que des fichiers non signés dans Téléchargements, sur le Bureau ou dans les dossiers temporaires ; sur les programmes installés, il se contente de signaler.
de Auch die zweite Engine ist vorsichtig: Sie verschiebt nur unsignierte Dateien aus Downloads, Desktop oder temporären Ordnern in die Quarantäne; bei installierten Programmen meldet sie nur.
pt O segundo motor também é cauteloso: coloca em quarentena apenas arquivos sem assinatura em Downloads, Área de Trabalho ou pastas temporárias; nos programas instalados ele só sinaliza.
pl Drugi silnik też jest ostrożny: do kwarantanny przenosi tylko niepodpisane pliki z folderu Pobrane, z Pulpitu lub z folderów tymczasowych; w zainstalowanych programach jedynie zgłasza.
ru Второй движок тоже осторожен: в карантин он помещает только неподписанные файлы из «Загрузок», с рабочего стола или из временных папок; установленные программы только отмечает.
zh 第二引擎同样谨慎：只隔离“下载”、“桌面”或临时文件夹中未签名的文件；对已安装的程序仅作提示。
ja 第2エンジンも慎重です。隔離するのは「ダウンロード」「デスクトップ」「一時フォルダー」の署名のないファイルだけで、インストール済みプログラムは通知にとどめます。
@@ Non vengono segnalati affatto i file firmati da Microsoft, quelli noti come legittimi e le semplici anomalie dei file.
en Files signed by Microsoft, files known to be legitimate and mere file anomalies are not flagged at all.
es No se señalan en absoluto los archivos firmados por Microsoft, los conocidos como legítimos ni las simples anomalías de los archivos.
fr Les fichiers signés par Microsoft, ceux connus comme légitimes et les simples anomalies de fichiers ne sont pas du tout signalés.
de Von Microsoft signierte Dateien, als harmlos bekannte Dateien und bloße Dateianomalien werden gar nicht gemeldet.
pt Arquivos assinados pela Microsoft, os conhecidos como legítimos e meras anomalias de arquivos não são sinalizados.
pl Pliki podpisane przez Microsoft, znane jako bezpieczne oraz zwykłe anomalie plików w ogóle nie są zgłaszane.
ru Файлы, подписанные Microsoft, заведомо легитимные и простые аномалии файлов не отмечаются вовсе.
zh Microsoft 签名的文件、已知合法的文件以及单纯的文件异常完全不会提示。
ja Microsoft が署名したファイル、正規と分かっているファイル、単なるファイルの異常は一切通知しません。
@@ Se il file è in uso, il programma chiude il processo che lo usa e lo toglie dall'avvio automatico; se non basta, riprova al prossimo avvio. Controlla anche dentro gli archivi zip.
en If the file is in use, the program closes the process using it and removes it from automatic startup; if that is not enough, it tries again at the next startup. It also checks inside zip archives.
es Si el archivo está en uso, el programa cierra el proceso que lo usa y lo quita del inicio automático; si no basta, lo intenta de nuevo en el siguiente arranque. También revisa dentro de los archivos zip.
fr Si le fichier est utilisé, le programme ferme le processus qui l'utilise et le retire du démarrage automatique ; si cela ne suffit pas, il réessaie au prochain démarrage. Il vérifie aussi l'intérieur des archives zip.
de Wird die Datei gerade verwendet, beendet das Programm den Prozess und entfernt sie aus dem Autostart; reicht das nicht, versucht es es beim nächsten Start erneut. Auch der Inhalt von Zip-Archiven wird geprüft.
pt Se o arquivo estiver em uso, o programa encerra o processo que o usa e o remove da inicialização automática; se não bastar, tenta de novo na próxima inicialização. Ele também verifica dentro de arquivos zip.
pl Jeśli plik jest w użyciu, program zamyka proces, który go używa, i usuwa go z autostartu; jeśli to nie wystarczy, próbuje ponownie przy następnym uruchomieniu. Sprawdza też wnętrze archiwów zip.
ru Если файл используется, программа завершает использующий его процесс и убирает его из автозапуска; если этого мало, повторяет при следующем запуске. Проверяется и содержимое zip-архивов.
zh 如果文件正在使用，程序会结束占用它的进程并将其从开机启动中移除；如果还不够，下次启动时再试。它还会检查 zip 压缩包内部。
ja ファイルが使用中の場合は、使用しているプロセスを終了して自動起動から外します。それでもだめなら次の起動時に再試行します。zip ファイルの中も検査します。
@@ Con "Segna come sicuro" (o ripristinando un file) non verrà più segnalato finché resta identico.
en With "Mark as safe" (or by restoring a file) it will not be flagged again as long as it stays identical.
es Con "Marcar como seguro" (o al restaurar un archivo) no se volverá a señalar mientras siga siendo idéntico.
fr Avec « Marquer comme sûr » (ou en restaurant un fichier), il ne sera plus signalé tant qu'il reste identique.
de Mit „Als sicher markieren“ (oder durch Wiederherstellen einer Datei) wird sie nicht mehr gemeldet, solange sie unverändert bleibt.
pt Com "Marcar como seguro" (ou ao restaurar um arquivo) ele não será mais sinalizado enquanto continuar idêntico.
pl Po użyciu „Oznacz jako bezpieczny” (lub przywróceniu pliku) nie będzie już zgłaszany, dopóki pozostaje identyczny.
ru После «Отметить как безопасный» (или восстановления файла) он больше не будет отмечаться, пока остаётся неизменным.
zh 使用“标记为安全”（或还原文件）后，只要文件保持不变，就不会再次提示。
ja 「安全とマーク」（またはファイルの復元）をすると、内容が変わらない限り再び通知されません。
@@ Fa eccezione il file di prova degli antivirus (EICAR), che viene riconosciuto sempre. Se la protezione di Windows non lascia leggere un file perché ci ha trovato un virus, il programma lo scrive.
en The exception is the antivirus test file (EICAR), which is always detected. If Windows protection does not let a file be read because it found a virus in it, the program says so.
es Es una excepción el archivo de prueba de los antivirus (EICAR), que se reconoce siempre. Si la protección de Windows no deja leer un archivo porque ha encontrado un virus en él, el programa lo indica.
fr Exception : le fichier de test des antivirus (EICAR), qui est toujours détecté. Si la protection Windows empêche de lire un fichier parce qu'elle y a trouvé un virus, le programme l'indique.
de Ausnahme ist die Antivirus-Testdatei (EICAR), die immer erkannt wird. Lässt der Windows-Schutz eine Datei nicht lesen, weil er darin einen Virus gefunden hat, weist das Programm darauf hin.
pt A exceção é o arquivo de teste dos antivírus (EICAR), que é sempre detectado. Se a proteção do Windows não deixar ler um arquivo porque encontrou um vírus nele, o programa avisa.
pl Wyjątkiem jest plik testowy antywirusów (EICAR), który jest zawsze wykrywany. Jeśli ochrona Windows nie pozwala odczytać pliku, bo znalazła w nim wirusa, program o tym informuje.
ru Исключение — тестовый файл антивирусов (EICAR), он распознаётся всегда. Если защита Windows не даёт прочитать файл, потому что нашла в нём вирус, программа сообщает об этом.
zh 例外是杀毒软件测试文件（EICAR），它总会被识别。如果 Windows 保护因在文件中发现病毒而不允许读取，程序会如实说明。
ja 例外はウイルス対策のテストファイル（EICAR）で、常に検出します。Windows の保護がウイルスを見つけて読み取りを許さないファイルは、その旨を表示します。
@@ Falsi allarmi verificati: quando il creatore del programma controlla un file e lo trova pulito, lo aggiunge a un elenco firmato che il programma scarica da solo. Da quel momento non viene più segnalato; se era in quarantena lo trovi indicato come falso allarme e puoi ripristinarlo.
en Verified false alarms: when the program's creator checks a file and finds it clean, it is added to a signed list that the program downloads by itself. From then on it is no longer flagged; if it was in quarantine you will see it marked as a false alarm and can restore it.
es Falsas alarmas verificadas: cuando el creador del programa revisa un archivo y lo encuentra limpio, lo añade a una lista firmada que el programa descarga solo. A partir de entonces ya no se señala; si estaba en cuarentena lo verás indicado como falsa alarma y podrás restaurarlo.
fr Fausses alertes vérifiées : quand le créateur du programme examine un fichier et le juge sain, il l'ajoute à une liste signée que le programme télécharge tout seul. Il n'est alors plus signalé ; s'il était en quarantaine, il apparaît comme fausse alerte et vous pouvez le restaurer.
de Geprüfte Fehlalarme: Wenn der Entwickler eine Datei prüft und sie sauber findet, kommt sie auf eine signierte Liste, die das Programm selbst herunterlädt. Ab dann wird sie nicht mehr gemeldet; lag sie in Quarantäne, ist sie als Fehlalarm gekennzeichnet und du kannst sie wiederherstellen.
pt Falsos alarmes verificados: quando o criador do programa examina um arquivo e o considera limpo, ele o adiciona a uma lista assinada que o programa baixa sozinho. A partir daí não é mais sinalizado; se estava em quarentena, aparece marcado como falso alarme e você pode restaurá-lo.
pl Zweryfikowane fałszywe alarmy: gdy twórca programu sprawdzi plik i uzna go za czysty, dodaje go do podpisanej listy, którą program sam pobiera. Od tej pory nie jest zgłaszany; jeśli był w kwarantannie, zobaczysz go oznaczonego jako fałszywy alarm i możesz go przywrócić.
ru Проверенные ложные срабатывания: когда автор программы проверяет файл и находит его чистым, он добавляет его в подписанный список, который программа загружает сама. После этого файл не отмечается; если он был в карантине, он будет помечен как ложное срабатывание и его можно восстановить.
zh 已核实的误报：当程序作者检查某个文件并确认干净时，会把它加入程序自动下载的已签名列表。此后不再提示；如果它在隔离区，会标为误报，你可以还原。
ja 確認済みの誤検出: 作者がファイルを調べて問題ないと判断すると、プログラムが自動でダウンロードする署名付きリストに追加します。以後は通知されません。隔離されていた場合は誤検出と表示され、復元できます。
@@ Il secondo motore installato dal programma è riconosciuto come sicuro, finché è identico all'originale.
en The second engine installed by the program is recognised as safe as long as it is identical to the original.
es El segundo motor instalado por el programa se reconoce como seguro mientras sea idéntico al original.
fr Le second moteur installé par le programme est reconnu comme sûr tant qu'il est identique à l'original.
de Die vom Programm installierte zweite Engine gilt als sicher, solange sie dem Original entspricht.
pt O segundo motor instalado pelo programa é reconhecido como seguro enquanto for idêntico ao original.
pl Drugi silnik zainstalowany przez program jest uznawany za bezpieczny, dopóki jest identyczny z oryginałem.
ru Установленный программой второй движок считается безопасным, пока он идентичен оригиналу.
zh 程序安装的第二引擎只要与原版一致，就视为安全。
ja プログラムがインストールした第2エンジンは、元のままである限り安全と認識されます。
@@ File sospetti
en Suspicious files
es Archivos sospechosos
fr Fichiers suspects
de Verdächtige Dateien
pt Arquivos suspeitos
pl Podejrzane pliki
ru Подозрительные файлы
zh 可疑文件
ja 不審なファイル
@@ I file segnalati ma non spostati restano nell'elenco File sospetti finché non decidi: segnarli come sicuri, metterli in quarantena o eliminarli. Nella Cronologia, doppio clic su una riga per vedere i file di quella scansione.
en Files that were flagged but not moved stay in the Suspicious files list until you decide: mark them as safe, quarantine them or delete them. In History, double-click a row to see the files from that scan.
es Los archivos señalados pero no movidos permanecen en la lista Archivos sospechosos hasta que decidas: marcarlos como seguros, ponerlos en cuarentena o eliminarlos. En el Historial, haz doble clic en una fila para ver los archivos de ese análisis.
fr Les fichiers signalés mais non déplacés restent dans la liste Fichiers suspects jusqu'à votre décision : les marquer comme sûrs, les mettre en quarantaine ou les supprimer. Dans l'Historique, double-cliquez sur une ligne pour voir les fichiers de cette analyse.
de Gemeldete, aber nicht verschobene Dateien bleiben in der Liste Verdächtige Dateien, bis du entscheidest: als sicher markieren, in Quarantäne verschieben oder löschen. Im Verlauf zeigt ein Doppelklick auf eine Zeile die Dateien dieses Scans.
pt Os arquivos sinalizados mas não movidos ficam na lista Arquivos suspeitos até você decidir: marcá-los como seguros, colocá-los em quarentena ou excluí-los. No Histórico, clique duas vezes em uma linha para ver os arquivos daquela verificação.
pl Pliki zgłoszone, ale nieprzeniesione, zostają na liście Podejrzane pliki, aż zdecydujesz: oznaczyć jako bezpieczne, przenieść do kwarantanny lub usunąć. W Historii kliknij dwukrotnie wiersz, aby zobaczyć pliki z tego skanowania.
ru Отмеченные, но не перемещённые файлы остаются в списке «Подозрительные файлы», пока вы не решите: отметить как безопасные, поместить в карантин или удалить. В «Истории» дважды щёлкните строку, чтобы увидеть файлы той проверки.
zh 被提示但未移动的文件会一直留在“可疑文件”列表中，直到你决定：标记为安全、隔离或删除。在“历史记录”中双击某一行可查看该次扫描的文件。
ja 通知されたが移動していないファイルは、判断するまで「不審なファイル」の一覧に残ります: 安全とマーク、隔離、または削除。「履歴」で行をダブルクリックすると、そのスキャンのファイルが表示されます。
@@ Strumenti
en Tools
es Herramientas
fr Outils
de Werkzeuge
pt Ferramentas
pl Narzędzia
ru Инструменты
zh 工具
ja ツール
@@ Controllo del PC: firewall, protezione di Windows, controllo account, aggiornamenti e file hosts.
en PC check: firewall, Windows protection, account control, updates and hosts file.
es Revisión del PC: firewall, protección de Windows, control de cuentas, actualizaciones y archivo hosts.
fr Contrôle du PC : pare-feu, protection Windows, contrôle de compte, mises à jour et fichier hosts.
de PC-Prüfung: Firewall, Windows-Schutz, Benutzerkontensteuerung, Updates und Hosts-Datei.
pt Verificação do PC: firewall, proteção do Windows, controle de conta, atualizações e arquivo hosts.
pl Kontrola komputera: zapora, ochrona Windows, kontrola konta, aktualizacje i plik hosts.
ru Проверка ПК: брандмауэр, защита Windows, контроль учётных записей, обновления и файл hosts.
zh 电脑检查：防火墙、Windows 保护、用户账户控制、更新和 hosts 文件。
ja PC チェック: ファイアウォール、Windows の保護、ユーザーアカウント制御、更新、hosts ファイル。
@@ Programmi all'avvio: tutto ciò che parte da solo (registro, cartella di avvio, attività pianificate non di Windows), quali voci sono firmate, con la possibilità di disattivarle e riattivarle.
en Startup programs: everything that starts by itself (registry, startup folder, non-Windows scheduled tasks), which entries are signed, with the option to disable and re-enable them.
es Programas de inicio: todo lo que arranca solo (registro, carpeta de inicio, tareas programadas que no son de Windows), qué entradas están firmadas, con la posibilidad de desactivarlas y reactivarlas.
fr Programmes au démarrage : tout ce qui se lance tout seul (registre, dossier de démarrage, tâches planifiées hors Windows), quelles entrées sont signées, avec la possibilité de les désactiver et de les réactiver.
de Autostart-Programme: alles, was von selbst startet (Registrierung, Autostart-Ordner, geplante Aufgaben außer denen von Windows), welche Einträge signiert sind, mit der Möglichkeit, sie zu deaktivieren und wieder zu aktivieren.
pt Programas de inicialização: tudo o que inicia sozinho (registro, pasta de inicialização, tarefas agendadas que não são do Windows), quais entradas são assinadas, com a opção de desativá-las e reativá-las.
pl Programy startowe: wszystko, co uruchamia się samo (rejestr, folder Autostart, zaplanowane zadania spoza Windows), które wpisy są podpisane, z możliwością ich wyłączenia i ponownego włączenia.
ru Автозагрузка: всё, что запускается само (реестр, папка автозагрузки, запланированные задачи не от Windows), какие записи подписаны, с возможностью отключить и снова включить их.
zh 启动项：所有自动启动的内容（注册表、启动文件夹、非 Windows 的计划任务）、哪些条目已签名，并可禁用和重新启用。
ja スタートアップ: 自動で起動するものすべて（レジストリ、スタートアップ フォルダー、Windows 以外のタスク）と署名の有無を表示し、無効化と再有効化ができます。
@@ Programmi in esecuzione: quali sono senza firma, con la possibilità di chiuderli o scansionarli.
en Running programs: which ones are unsigned, with the option to close or scan them.
es Programas en ejecución: cuáles no tienen firma, con la posibilidad de cerrarlos o analizarlos.
fr Programmes en cours : lesquels ne sont pas signés, avec la possibilité de les fermer ou de les analyser.
de Laufende Programme: welche unsigniert sind, mit der Möglichkeit, sie zu beenden oder zu scannen.
pt Programas em execução: quais não têm assinatura, com a opção de fechá-los ou verificá-los.
pl Działające programy: które są bez podpisu, z możliwością ich zamknięcia lub przeskanowania.
ru Запущенные программы: какие из них без подписи, с возможностью закрыть или проверить их.
zh 正在运行的程序：哪些未签名，并可结束或扫描。
ja 実行中のプログラム: 署名のないものを表示し、終了やスキャンができます。
@@ Connessioni di rete: quali programmi stanno comunicando con internet e verso dove.
en Network connections: which programs are talking to the internet and where to.
es Conexiones de red: qué programas se están comunicando con internet y hacia dónde.
fr Connexions réseau : quels programmes communiquent avec internet, et vers où.
de Netzwerkverbindungen: welche Programme mit dem Internet kommunizieren und wohin.
pt Conexões de rede: quais programas estão se comunicando com a internet e para onde.
pl Połączenia sieciowe: które programy komunikują się z internetem i dokąd.
ru Сетевые подключения: какие программы общаются с интернетом и куда.
zh 网络连接：哪些程序正在联网以及连到哪里。
ja ネットワーク接続: どのプログラムがどこと通信しているか。
@@ Estensioni del browser: cosa possono fare quelle installate.
en Browser extensions: what the installed ones can do.
es Extensiones del navegador: qué pueden hacer las instaladas.
fr Extensions du navigateur : ce que peuvent faire celles qui sont installées.
de Browser-Erweiterungen: was die installierten tun dürfen.
pt Extensões do navegador: o que as instaladas podem fazer.
pl Rozszerzenia przeglądarki: co potrafią te zainstalowane.
ru Расширения браузера: что умеют установленные.
zh 浏览器扩展：已安装的扩展能做什么。
ja ブラウザー拡張機能: インストール済みの拡張機能ができること。
@@ Analizza un file: impronta, firma, esito dei controlli di un singolo file.
en Analyze a file: fingerprint, signature and check results for a single file.
es Analizar un archivo: huella, firma y resultado de las comprobaciones de un solo archivo.
fr Analyser un fichier : empreinte, signature et résultat des contrôles d'un seul fichier.
de Datei analysieren: Fingerabdruck, Signatur und Prüfergebnis einer einzelnen Datei.
pt Analisar um arquivo: impressão digital, assinatura e resultado das verificações de um único arquivo.
pl Analizuj plik: odcisk, podpis i wyniki kontroli pojedynczego pliku.
ru Анализ файла: отпечаток, подпись и результаты проверок одного файла.
zh 分析文件：单个文件的指纹、签名和检查结果。
ja ファイルを解析: 1つのファイルの指紋、署名、検査結果。
@@ Pulizia: elimina i file temporanei vecchi di più di un giorno, dopo la tua conferma.
en Cleanup: deletes temporary files older than one day, after you confirm.
es Limpieza: elimina los archivos temporales de más de un día, tras tu confirmación.
fr Nettoyage : supprime les fichiers temporaires de plus d'un jour, après votre confirmation.
de Bereinigung: löscht nach deiner Bestätigung temporäre Dateien, die älter als ein Tag sind.
pt Limpeza: apaga arquivos temporários com mais de um dia, após a sua confirmação.
pl Czyszczenie: usuwa pliki tymczasowe starsze niż jeden dzień, po twoim potwierdzeniu.
ru Очистка: удаляет временные файлы старше одного дня после вашего подтверждения.
zh 清理：经你确认后删除一天以前的临时文件。
ja クリーンアップ: 1日より古い一時ファイルを、確認のうえ削除します。
@@ Protezione web: su richiesta usa un servizio pubblico di filtraggio che blocca i siti pericolosi noti.
en Web protection: on request uses a public filtering service that blocks known dangerous sites.
es Protección web: si lo pides, usa un servicio público de filtrado que bloquea los sitios peligrosos conocidos.
fr Protection web : sur demande, utilise un service public de filtrage qui bloque les sites dangereux connus.
de Web-Schutz: nutzt auf Wunsch einen öffentlichen Filterdienst, der bekannte gefährliche Seiten blockiert.
pt Proteção web: sob pedido, usa um serviço público de filtragem que bloqueia sites perigosos conhecidos.
pl Ochrona sieci: na życzenie korzysta z publicznej usługi filtrującej, która blokuje znane niebezpieczne strony.
ru Веб-защита: по желанию использует общедоступный сервис фильтрации, блокирующий известные опасные сайты.
zh 网页保护：按需使用公共过滤服务，拦截已知危险网站。
ja Web 保護: 希望した場合、既知の危険なサイトをブロックする公開フィルタリングサービスを使います。
@@ Protezione cartelle: su richiesta attiva quella di Windows, che blocca le modifiche ai tuoi documenti da programmi sconosciuti. In quel caso anche la quarantena può non riuscire in quelle cartelle.
en Folder protection: on request turns on the Windows one, which blocks unknown programs from changing your documents. In that case quarantine may also fail in those folders.
es Protección de carpetas: si lo pides, activa la de Windows, que impide que programas desconocidos modifiquen tus documentos. En ese caso la cuarentena también puede fallar en esas carpetas.
fr Protection des dossiers : sur demande, active celle de Windows, qui empêche les programmes inconnus de modifier vos documents. Dans ce cas, la quarantaine peut aussi échouer dans ces dossiers.
de Ordnerschutz: aktiviert auf Wunsch den von Windows, der unbekannte Programme daran hindert, deine Dokumente zu ändern. Dann kann in diesen Ordnern auch die Quarantäne fehlschlagen.
pt Proteção de pastas: sob pedido, ativa a do Windows, que impede programas desconhecidos de alterar seus documentos. Nesse caso a quarentena também pode falhar nessas pastas.
pl Ochrona folderów: na życzenie włącza tę z Windows, która nie pozwala nieznanym programom zmieniać twoich dokumentów. Wtedy także kwarantanna może się w tych folderach nie udać.
ru Защита папок: по желанию включает встроенную в Windows, которая не даёт неизвестным программам изменять ваши документы. Тогда и карантин в этих папках может не сработать.
zh 文件夹保护：按需开启 Windows 自带的功能，阻止未知程序修改你的文档。此时在这些文件夹中隔离也可能失败。
ja フォルダー保護: 希望した場合、Windows の機能を有効にし、未知のプログラムがドキュメントを変更するのを防ぎます。その場合、そのフォルダーでは隔離も失敗することがあります。
@@ Aggiornamenti e cronologia
en Updates and history
es Actualizaciones e historial
fr Mises à jour et historique
de Updates und Verlauf
pt Atualizações e histórico
pl Aktualizacje i historia
ru Обновления и история
zh 更新与历史记录
ja 更新と履歴
@@ Anche il programma si aggiorna da solo: appena lo apri, e ogni due ore mentre è acceso, cerca una versione nuova, accetta solo quelle firmate, la installa e si riavvia da solo. Se è in corso una scansione o un aggiornamento aspetta che finisca; se stai guardando i risultati di una scansione, aspetta che chiudi la finestra. Python e i motori si aggiornano invece rilanciando l'installazione.
en The program also updates itself: as soon as you open it, and every two hours while it is running, it looks for a new version, accepts only signed ones, installs it and restarts by itself. If a scan or an update is running it waits for it to finish; if you are looking at scan results, it waits until you close the window. Python and the engines are updated instead by running the installer again.
es El programa también se actualiza solo: nada más abrirlo, y cada dos horas mientras está encendido, busca una versión nueva, solo acepta las firmadas, la instala y se reinicia solo. Si hay un análisis o una actualización en curso, espera a que termine; si estás viendo los resultados de un análisis, espera a que cierres la ventana. Python y los motores, en cambio, se actualizan volviendo a ejecutar la instalación.
fr Le programme se met aussi à jour tout seul : dès son ouverture, puis toutes les deux heures tant qu'il tourne, il cherche une nouvelle version, n'accepte que les versions signées, l'installe et redémarre seul. Si une analyse ou une mise à jour est en cours, il attend qu'elle se termine ; si vous consultez les résultats d'une analyse, il attend que vous fermiez la fenêtre. Python et les moteurs se mettent à jour en relançant l'installation.
de Auch das Programm aktualisiert sich selbst: gleich beim Öffnen und alle zwei Stunden, während es läuft, sucht es nach einer neuen Version, akzeptiert nur signierte, installiert sie und startet selbst neu. Läuft ein Scan oder Update, wartet es bis zum Ende; siehst du dir Scan-Ergebnisse an, wartet es, bis du das Fenster schließt. Python und die Engines werden dagegen aktualisiert, indem du die Installation erneut ausführst.
pt O programa também se atualiza sozinho: assim que você o abre, e a cada duas horas enquanto está ligado, procura uma versão nova, aceita apenas as assinadas, instala e reinicia sozinho. Se houver uma verificação ou atualização em andamento, espera terminar; se você estiver vendo os resultados de uma verificação, espera você fechar a janela. Já o Python e os motores são atualizados executando a instalação novamente.
pl Program aktualizuje się też sam: zaraz po otwarciu i co dwie godziny, gdy działa, szuka nowej wersji, przyjmuje tylko podpisane, instaluje ją i sam się uruchamia ponownie. Jeśli trwa skanowanie lub aktualizacja, czeka na koniec; jeśli przeglądasz wyniki skanowania, czeka, aż zamkniesz okno. Python i silniki aktualizuje się natomiast, uruchamiając ponownie instalator.
ru Программа обновляется и сама: сразу после открытия и каждые два часа, пока работает, она ищет новую версию, принимает только подписанные, устанавливает и перезапускается. Если идёт проверка или обновление, она дождётся окончания; если вы смотрите результаты проверки, дождётся, пока вы закроете окно. Python и движки обновляются повторным запуском установки.
zh 程序本身也会自动更新：打开时以及运行期间每两小时查找新版本，只接受已签名的版本，安装后自动重启。如果正在扫描或更新，会等它结束；如果你正在查看扫描结果，会等你关闭窗口。Python 和引擎则通过重新运行安装程序来更新。
ja プログラム自体も自動で更新されます。起動直後と実行中は2時間ごとに新しいバージョンを確認し、署名されたものだけを受け付けてインストールし、自動で再起動します。スキャンや更新の実行中は終了を待ち、スキャン結果を表示している間はウィンドウを閉じるまで待ちます。Python とエンジンはインストーラーを再実行して更新します。
@@ Nella Home c'è scritto quando è in corso una scansione o un aggiornamento: un clic porta alla sua scheda.
en The Home screen says when a scan or an update is running: one click takes you to its tab.
es En Inicio se indica cuándo hay un análisis o una actualización en curso: un clic lleva a su pestaña.
fr L'Accueil indique quand une analyse ou une mise à jour est en cours : un clic mène à son onglet.
de Auf der Startseite steht, wenn ein Scan oder Update läuft: Ein Klick führt zum passenden Reiter.
pt O Início informa quando há uma verificação ou atualização em andamento: um clique leva à aba correspondente.
pl Na ekranie Start widać, kiedy trwa skanowanie lub aktualizacja: kliknięcie przenosi do odpowiedniej karty.
ru На главном экране видно, когда идёт проверка или обновление: щелчок открывает соответствующую вкладку.
zh 主页会显示何时正在扫描或更新：单击即可进入相应标签页。
ja ホーム画面にはスキャンや更新の実行中であることが表示されます。クリックすると該当タブに移動します。
@@ I colori seguono il tema chiaro o scuro di Windows. Sui computer con poca memoria il motore si carica solo quando serve.
en The colours follow the light or dark theme of Windows. On computers with little memory the engine is loaded only when needed.
es Los colores siguen el tema claro u oscuro de Windows. En equipos con poca memoria, el motor se carga solo cuando hace falta.
fr Les couleurs suivent le thème clair ou sombre de Windows. Sur les ordinateurs avec peu de mémoire, le moteur n'est chargé qu'en cas de besoin.
de Die Farben folgen dem hellen oder dunklen Design von Windows. Auf Computern mit wenig Arbeitsspeicher wird die Engine nur bei Bedarf geladen.
pt As cores seguem o tema claro ou escuro do Windows. Em computadores com pouca memória, o motor é carregado só quando necessário.
pl Kolory są zgodne z jasnym lub ciemnym motywem Windows. Na komputerach z małą ilością pamięci silnik ładuje się tylko w razie potrzeby.
ru Цвета следуют светлой или тёмной теме Windows. На компьютерах с небольшой памятью движок загружается только по необходимости.
zh 界面颜色跟随 Windows 的浅色或深色主题。内存较小的电脑上，引擎只在需要时加载。
ja 色は Windows のライト/ダーク テーマに従います。メモリの少ないパソコンでは、エンジンは必要なときだけ読み込みます。
@@ La Cronologia conserva le scansioni fatte e le minacce trovate, e permette di salvare un rapporto.
en History keeps the scans you ran and the threats found, and lets you save a report.
es El Historial conserva los análisis realizados y las amenazas encontradas, y permite guardar un informe.
fr L'Historique conserve les analyses effectuées et les menaces trouvées, et permet d'enregistrer un rapport.
de Der Verlauf speichert durchgeführte Scans und gefundene Bedrohungen und ermöglicht, einen Bericht zu speichern.
pt O Histórico guarda as verificações feitas e as ameaças encontradas e permite salvar um relatório.
pl Historia przechowuje wykonane skanowania i znalezione zagrożenia oraz pozwala zapisać raport.
ru «История» хранит выполненные проверки и найденные угрозы и позволяет сохранить отчёт.
zh “历史记录”保存做过的扫描和发现的威胁，并可保存报告。
ja 「履歴」には実行したスキャンと見つかった脅威が保存され、レポートを保存できます。
@@ Registro e segnalazioni
en Log and reports
es Registro e informes
fr Journal et signalements
de Protokoll und Berichte
pt Registro e relatos
pl Dziennik i zgłoszenia
ru Журнал и отчёты
zh 日志与反馈
ja ログとレポート
@@ Il programma annota in un registro avvii, aggiornamenti, scansioni, tempi, quarantena ed errori. Con "Apri il registro" lo leggi sul tuo computer.
en The program records in a log startups, updates, scans, times, quarantine and errors. With "Open log" you can read it on your computer.
es El programa anota en un registro arranques, actualizaciones, análisis, tiempos, cuarentena y errores. Con "Abrir el registro" lo lees en tu equipo.
fr Le programme note dans un journal les démarrages, mises à jour, analyses, durées, quarantaine et erreurs. Avec « Ouvrir le journal », vous le lisez sur votre ordinateur.
de Das Programm hält in einem Protokoll Starts, Updates, Scans, Zeiten, Quarantäne und Fehler fest. Mit „Protokoll öffnen“ liest du es auf deinem Computer.
pt O programa anota num registro inicializações, atualizações, verificações, tempos, quarentena e erros. Com "Abrir o registro" você o lê no seu computador.
pl Program zapisuje w dzienniku uruchomienia, aktualizacje, skanowania, czasy, kwarantannę i błędy. Przyciskiem „Otwórz dziennik” przeczytasz go na swoim komputerze.
ru Программа записывает в журнал запуски, обновления, проверки, время, карантин и ошибки. Кнопкой «Открыть журнал» его можно прочитать на своём компьютере.
zh 程序在日志中记录启动、更新、扫描、用时、隔离和错误。点击“打开日志”可在自己的电脑上查看。
ja 起動、更新、スキャン、所要時間、隔離、エラーをログに記録します。「ログを開く」で自分のパソコン上で読めます。
@@ Il nome utente di Windows viene cancellato dal testo, anche quando sta nel nome di una cartella o di un file; restano gli altri nomi di file e programmi.
en The Windows user name is removed from the text, even when it is part of a folder or file name; other file and program names remain.
es El nombre de usuario de Windows se borra del texto, incluso cuando forma parte del nombre de una carpeta o de un archivo; los demás nombres de archivos y programas se mantienen.
fr Le nom d'utilisateur Windows est effacé du texte, même lorsqu'il figure dans un nom de dossier ou de fichier ; les autres noms de fichiers et de programmes restent.
de Der Windows-Benutzername wird aus dem Text entfernt, auch wenn er Teil eines Ordner- oder Dateinamens ist; andere Datei- und Programmnamen bleiben erhalten.
pt O nome de usuário do Windows é apagado do texto, mesmo quando faz parte do nome de uma pasta ou de um arquivo; os demais nomes de arquivos e programas permanecem.
pl Nazwa użytkownika Windows jest usuwana z tekstu, także gdy jest częścią nazwy folderu lub pliku; pozostałe nazwy plików i programów zostają.
ru Имя пользователя Windows удаляется из текста, даже если оно есть в названии папки или файла; остальные имена файлов и программ остаются.
zh Windows 用户名会从文字中删除，即使它出现在文件夹或文件名中；其他文件和程序名称保留。
ja Windows のユーザー名は、フォルダー名やファイル名に含まれる場合も本文から削除されます。その他のファイル名やプログラム名は残ります。
@@ Segnalazione del giorno: una volta al giorno, qualche minuto dopo l'avvio, al creatore arriva da solo anche il registro, per scoprire errori e problemi. In questo invio automatico i nomi dei documenti e delle cartelle vengono nascosti (restano il genere di cartella, il tipo di file e i nomi di programmi e librerie).
en Daily report: once a day, a few minutes after startup, the creator also automatically receives the log, to find errors and problems. In this automatic send the names of documents and folders are hidden (the kind of folder, the file type and the names of programs and libraries remain).
es Informe diario: una vez al día, unos minutos después del arranque, al creador le llega también automáticamente el registro, para descubrir errores y problemas. En este envío automático los nombres de documentos y carpetas se ocultan (quedan el tipo de carpeta, el tipo de archivo y los nombres de programas y bibliotecas).
fr Signalement quotidien : une fois par jour, quelques minutes après le démarrage, le créateur reçoit aussi automatiquement le journal, pour découvrir erreurs et problèmes. Dans cet envoi automatique, les noms de documents et de dossiers sont masqués (restent le genre de dossier, le type de fichier et les noms de programmes et de bibliothèques).
de Tagesbericht: Einmal täglich, einige Minuten nach dem Start, erhält der Entwickler auch automatisch das Protokoll, um Fehler und Probleme zu finden. Bei diesem automatischen Senden werden die Namen von Dokumenten und Ordnern verborgen (übrig bleiben die Art des Ordners, der Dateityp und die Namen von Programmen und Bibliotheken).
pt Relato diário: uma vez por dia, alguns minutos após a inicialização, o criador também recebe automaticamente o registro, para descobrir erros e problemas. Nesse envio automático os nomes de documentos e pastas são ocultados (ficam o tipo de pasta, o tipo de arquivo e os nomes de programas e bibliotecas).
pl Zgłoszenie dzienne: raz dziennie, kilka minut po uruchomieniu, twórca automatycznie otrzymuje też dziennik, aby wykrywać błędy i problemy. W tej automatycznej wysyłce nazwy dokumentów i folderów są ukrywane (zostają rodzaj folderu, typ pliku oraz nazwy programów i bibliotek).
ru Ежедневный отчёт: раз в день, через несколько минут после запуска, автор также автоматически получает журнал, чтобы находить ошибки и проблемы. В этой автоматической отправке названия документов и папок скрываются (остаются вид папки, тип файла и названия программ и библиотек).
zh 每日反馈：每天一次，在启动几分钟后，作者还会自动收到日志，用于发现错误和问题。在这种自动发送中，文档和文件夹名称会被隐藏（保留文件夹类别、文件类型以及程序和库的名称）。
ja 毎日のレポート: 1日1回、起動の数分後に、エラーや問題を見つけるためログも自動で作者に送られます。この自動送信ではドキュメントとフォルダーの名前は隠されます（フォルダーの種類、ファイルの種類、プログラムとライブラリの名前は残ります）。
@@ Privacy
en Privacy
es Privacidad
fr Confidentialité
de Datenschutz
pt Privacidade
pl Prywatność
ru Конфиденциальность
zh 隐私
ja プライバシー
@@ Limiti
en Limits
es Límites
fr Limites
de Grenzen
pt Limites
pl Ograniczenia
ru Ограничения
zh 局限
ja 制限事項
@@ Non sostituisce la protezione di Windows, che va lasciata attiva: qui nessun file viene bloccato mentre lo apri. Un programma pericoloso viene chiuso dopo essere partito, non prima.
en It does not replace Windows protection, which should stay on: here no file is blocked while you open it. A dangerous program is closed after it has started, not before.
es No sustituye a la protección de Windows, que debe seguir activa: aquí ningún archivo se bloquea mientras lo abres. Un programa peligroso se cierra después de haber arrancado, no antes.
fr Il ne remplace pas la protection Windows, qui doit rester active : ici, aucun fichier n'est bloqué au moment où vous l'ouvrez. Un programme dangereux est fermé après son lancement, pas avant.
de Es ersetzt nicht den Windows-Schutz, der aktiv bleiben sollte: Hier wird keine Datei beim Öffnen blockiert. Ein gefährliches Programm wird erst beendet, nachdem es gestartet ist, nicht vorher.
pt Não substitui a proteção do Windows, que deve continuar ativa: aqui nenhum arquivo é bloqueado enquanto você o abre. Um programa perigoso é fechado depois de iniciar, não antes.
pl Nie zastępuje ochrony Windows, która powinna pozostać włączona: tutaj żaden plik nie jest blokowany w chwili otwierania. Niebezpieczny program jest zamykany po uruchomieniu, a nie przed nim.
ru Программа не заменяет защиту Windows, которую нужно оставить включённой: здесь ни один файл не блокируется в момент открытия. Опасная программа закрывается уже после запуска, а не до него.
zh 它不能替代 Windows 保护，后者应保持开启：本程序不会在你打开文件时拦截。危险程序是在启动之后被关闭，而不是之前。
ja Windows の保護の代わりにはなりません。Windows の保護は有効のままにしてください。このプログラムは、ファイルを開く時点ではブロックしません。危険なプログラムは起動後に終了させるのであり、起動前ではありません。
@@ Il controllo dei programmi avviati guarda il programma, non gli script che vengono eseguiti tramite i programmi di Windows.
en The check on started programs looks at the program, not at the scripts run through Windows programs.
es El control de los programas iniciados examina el programa, no los scripts que se ejecutan mediante programas de Windows.
fr Le contrôle des programmes lancés examine le programme, pas les scripts exécutés par les programmes de Windows.
de Die Prüfung gestarteter Programme betrachtet das Programm, nicht die Skripte, die über Windows-Programme ausgeführt werden.
pt A verificação dos programas iniciados olha o programa, não os scripts executados por programas do Windows.
pl Kontrola uruchamianych programów dotyczy programu, a nie skryptów wykonywanych przez programy Windows.
ru Контроль запускаемых программ смотрит на саму программу, а не на скрипты, выполняемые программами Windows.
zh 对启动程序的检查针对程序本身，不针对通过 Windows 程序执行的脚本。
ja 起動したプログラムの検査は、プログラム自体が対象で、Windows のプログラム経由で実行されるスクリプトは対象外です。
@@ Nessun antivirus rileva tutte le minacce.
en No antivirus detects every threat.
es Ningún antivirus detecta todas las amenazas.
fr Aucun antivirus ne détecte toutes les menaces.
de Kein Virenschutz erkennt alle Bedrohungen.
pt Nenhum antivírus detecta todas as ameaças.
pl Żaden antywirus nie wykrywa wszystkich zagrożeń.
ru Ни один антивирус не обнаруживает все угрозы.
zh 没有任何杀毒软件能检出全部威胁。
ja すべての脅威を検出できるウイルス対策ソフトはありません。
@@ Riconosce soprattutto minacce già note: una nuova o modificata può sfuggire.
en It mainly recognises already known threats: a new or modified one can slip through.
es Reconoce sobre todo amenazas ya conocidas: una nueva o modificada puede escapar.
fr Il reconnaît surtout des menaces déjà connues : une menace nouvelle ou modifiée peut passer.
de Es erkennt vor allem bereits bekannte Bedrohungen: Eine neue oder veränderte kann durchrutschen.
pt Reconhece principalmente ameaças já conhecidas: uma nova ou modificada pode escapar.
pl Rozpoznaje głównie znane już zagrożenia: nowe lub zmodyfikowane może się prześlizgnąć.
ru Распознаются в основном уже известные угрозы: новая или изменённая может проскочить.
zh 主要识别已知威胁：新的或改动过的可能漏网。
ja 主に既知の脅威を検出します。新しいものや改変されたものはすり抜けることがあります。
@@ Possono esserci falsi allarmi: controlla sempre prima di eliminare un file.
en There may be false alarms: always check before deleting a file.
es Puede haber falsas alarmas: comprueba siempre antes de eliminar un archivo.
fr De fausses alertes sont possibles : vérifiez toujours avant de supprimer un fichier.
de Fehlalarme sind möglich: Prüfe immer, bevor du eine Datei löschst.
pt Podem ocorrer falsos alarmes: sempre confira antes de excluir um arquivo.
pl Zdarzają się fałszywe alarmy: zawsze sprawdź przed usunięciem pliku.
ru Возможны ложные срабатывания: всегда проверяйте, прежде чем удалять файл.
zh 可能出现误报：删除文件前请务必核实。
ja 誤検出の可能性があります。ファイルを削除する前に必ず確認してください。
@@ Completa
en Full
es Completo
fr Complète
de Vollständig
pt Completa
pl Pełne
ru Полная
zh 全盘
ja フル
@@ Scansione rapida
en Quick scan
es Análisis rápido
fr Analyse rapide
de Schnellscan
pt Verificação rápida
pl Szybkie skanowanie
ru Быстрая проверка
zh 快速扫描
ja クイックスキャン
@@ Scansione completa
en Full scan
es Análisis completo
fr Analyse complète
de Vollständiger Scan
pt Verificação completa
pl Pełne skanowanie
ru Полная проверка
zh 全盘扫描
ja フルスキャン
@@ Scegli cartella
en Choose folder
es Elegir carpeta
fr Choisir un dossier
de Ordner wählen
pt Escolher pasta
pl Wybierz folder
ru Выбрать папку
zh 选择文件夹
ja フォルダーを選択
@@ Aggiorna
en Update
es Actualizar
fr Mettre à jour
de Aktualisieren
pt Atualizar
pl Aktualizuj
ru Обновить
zh 更新
ja 更新
@@ Quarantena
en Quarantine
es Cuarentena
fr Quarantaine
de Quarantäne
pt Quarentena
pl Kwarantanna
ru Карантин
zh 隔离区
ja 隔離
@@ Cronologia
en History
es Historial
fr Historique
de Verlauf
pt Histórico
pl Historia
ru История
zh 历史记录
ja 履歴
@@ Controllo del PC
en PC check
es Revisión del PC
fr Contrôle du PC
de PC-Prüfung
pt Verificação do PC
pl Kontrola komputera
ru Проверка ПК
zh 电脑检查
ja PC チェック
@@ Programmi all'avvio
en Startup programs
es Programas de inicio
fr Programmes au démarrage
de Autostart-Programme
pt Programas de inicialização
pl Programy startowe
ru Автозагрузка
zh 启动项
ja スタートアップ
@@ Pulizia
en Cleanup
es Limpieza
fr Nettoyage
de Bereinigung
pt Limpeza
pl Czyszczenie
ru Очистка
zh 清理
ja クリーンアップ
@@ Analizza un file
en Analyze a file
es Analizar un archivo
fr Analyser un fichier
de Datei analysieren
pt Analisar um arquivo
pl Analizuj plik
ru Анализ файла
zh 分析文件
ja ファイルを解析
@@ Connessioni di rete
en Network connections
es Conexiones de red
fr Connexions réseau
de Netzwerkverbindungen
pt Conexões de rede
pl Połączenia sieciowe
ru Сетевые подключения
zh 网络连接
ja ネットワーク接続
@@ Estensioni browser
en Browser extensions
es Extensiones del navegador
fr Extensions du navigateur
de Browser-Erweiterungen
pt Extensões do navegador
pl Rozszerzenia przeglądarki
ru Расширения браузера
zh 浏览器扩展
ja ブラウザー拡張機能
@@ Personalizzata
en Custom
es Personalizado
fr Personnalisée
de Benutzerdefiniert
pt Personalizada
pl Niestandardowe
ru Выборочная
zh 自定义
ja カスタム
@@ Motore non trovato: rilancia l'installazione.
en Engine not found: run the installer again.
es Motor no encontrado: vuelve a ejecutar la instalación.
fr Moteur introuvable : relancez l'installation.
de Engine nicht gefunden: Installation erneut ausführen.
pt Motor não encontrado: execute a instalação novamente.
pl Nie znaleziono silnika: uruchom ponownie instalator.
ru Движок не найден: запустите установку заново.
zh 未找到引擎：请重新运行安装程序。
ja エンジンが見つかりません。インストーラーを再実行してください。
@@ Protezione incompleta
en Incomplete protection
es Protección incompleta
fr Protection incomplète
de Schutz unvollständig
pt Proteção incompleta
pl Ochrona niepełna
ru Защита неполная
zh 保护不完整
ja 保護が不完全
@@ Puoi seguirla nella sua scheda.
en You can follow it in its tab.
es Puedes seguirlo en su pestaña.
fr Vous pouvez la suivre dans son onglet.
de Du kannst ihn in seinem Reiter verfolgen.
pt Você pode acompanhá-la na aba dela.
pl Możesz je śledzić w jego karcie.
ru Следить можно на её вкладке.
zh 可在对应标签页中查看进度。
ja 進行状況は該当タブで確認できます。
@@ Scansione in corso...
en Scanning...
es Análisis en curso...
fr Analyse en cours...
de Scan läuft...
pt Verificação em andamento...
pl Trwa skanowanie...
ru Идёт проверка...
zh 正在扫描...
ja スキャン中...
@@ Aggiornamenti in corso...
en Updating...
es Actualización en curso...
fr Mises à jour en cours...
de Updates laufen...
pt Atualizações em andamento...
pl Trwa aktualizacja...
ru Идёт обновление...
zh 正在更新...
ja 更新中...
@@ Puoi seguirli nella sua scheda.
en You can follow them in their tab.
es Puedes seguirla en su pestaña.
fr Vous pouvez les suivre dans leur onglet.
de Du kannst sie in ihrem Reiter verfolgen.
pt Você pode acompanhá-las na aba delas.
pl Możesz ją śledzić w jej karcie.
ru Следить можно на вкладке обновлений.
zh 可在对应标签页中查看进度。
ja 進行状況は該当タブで確認できます。
@@ Nuova versione {0}
en New version {0}
es Nueva versión {0}
fr Nouvelle version {0}
de Neue Version {0}
pt Nova versão {0}
pl Nowa wersja {0}
ru Новая версия {0}
zh 新版本 {0}
ja 新しいバージョン {0}
@@ La installo e mi riavvio da solo: un attimo.
en Installing it and restarting by myself: one moment.
es La instalo y me reinicio solo: un momento.
fr Je l'installe et je redémarre tout seul : un instant.
de Ich installiere sie und starte selbst neu: einen Moment.
pt Vou instalar e reiniciar sozinho: um instante.
pl Instaluję ją i sam uruchomię się ponownie: chwileczkę.
ru Устанавливаю и перезапускаюсь сам: минутку.
zh 正在安装，随后自动重启：请稍候。
ja インストールして自動で再起動します。お待ちください。
@@ Si installa da sola quando chiudi la finestra.
en It installs by itself when you close the window.
es Se instala sola cuando cierres la ventana.
fr Elle s'installe seule quand vous fermez la fenêtre.
de Sie wird installiert, sobald du das Fenster schließt.
pt Ela se instala sozinha quando você fechar a janela.
pl Zainstaluje się sama, gdy zamkniesz okno.
ru Установится сама, когда вы закроете окно.
zh 关闭窗口后会自动安装。
ja ウィンドウを閉じると自動でインストールします。
@@ Si installa da sola appena finisce quello che stai facendo.
en It installs by itself as soon as what you are doing is finished.
es Se instala sola en cuanto termine lo que estás haciendo.
fr Elle s'installe seule dès que ce que vous faites est terminé.
de Sie wird installiert, sobald deine aktuelle Aktion fertig ist.
pt Ela se instala sozinha assim que terminar o que você está fazendo.
pl Zainstaluje się sama, gdy skończy się to, co robisz.
ru Установится сама, как только закончится текущее действие.
zh 当前操作结束后会自动安装。
ja 実行中の処理が終わり次第、自動でインストールします。
@@ Controlla la protezione
en Check your protection
es Revisa la protección
fr Vérifiez la protection
de Schutz prüfen
pt Verifique a proteção
pl Sprawdź ochronę
ru Проверьте защиту
zh 请检查保护状态
ja 保護を確認してください
@@ Windows segnala un problema con l'antivirus in tempo reale: clicca qui per aprire Sicurezza di Windows.
en Windows reports a problem with the real-time antivirus: click here to open Windows Security.
es Windows indica un problema con el antivirus en tiempo real: haz clic aquí para abrir Seguridad de Windows.
fr Windows signale un problème avec l'antivirus en temps réel : cliquez ici pour ouvrir Sécurité Windows.
de Windows meldet ein Problem mit dem Echtzeit-Virenschutz: Hier klicken, um Windows-Sicherheit zu öffnen.
pt O Windows indica um problema com o antivírus em tempo real: clique aqui para abrir a Segurança do Windows.
pl Windows zgłasza problem z antywirusem czasu rzeczywistego: kliknij, aby otworzyć Zabezpieczenia Windows.
ru Windows сообщает о проблеме с антивирусом реального времени: нажмите, чтобы открыть «Безопасность Windows».
zh Windows 报告实时防病毒出现问题：单击此处打开 Windows 安全中心。
ja Windows がリアルタイム保護の問題を報告しています。クリックして Windows セキュリティを開いてください。
@@ Aggiornamento necessario
en Update needed
es Actualización necesaria
fr Mise à jour nécessaire
de Update erforderlich
pt Atualização necessária
pl Wymagana aktualizacja
ru Требуется обновление
zh 需要更新
ja 更新が必要です
@@ File da controllare
en Files to check
es Archivos por revisar
fr Fichiers à vérifier
de Dateien zu prüfen
pt Arquivos para verificar
pl Pliki do sprawdzenia
ru Есть файлы для проверки
zh 有文件需要检查
ja 確認が必要なファイル
@@ {0} file sospetti: clicca qui per vederli.
en Suspicious files: {0}. Click here to see them.
es Archivos sospechosos: {0}. Haz clic aquí para verlos.
fr Fichiers suspects : {0}. Cliquez ici pour les voir.
de Verdächtige Dateien: {0}. Zum Ansehen hier klicken.
pt Arquivos suspeitos: {0}. Clique aqui para ver.
pl Podejrzane pliki: {0}. Kliknij tutaj, aby je zobaczyć.
ru Подозрительных файлов: {0}. Нажмите, чтобы посмотреть.
zh {0} 个可疑文件：单击此处查看。
ja 不審なファイル {0} 件: クリックして確認してください。
@@ Esegui una scansione quando vuoi controllare il computer.
en Run a scan whenever you want to check your computer.
es Haz un análisis cuando quieras revisar el equipo.
fr Lancez une analyse quand vous voulez vérifier l'ordinateur.
de Starte einen Scan, wann immer du den Computer prüfen willst.
pt Faça uma verificação quando quiser conferir o computador.
pl Uruchom skanowanie, kiedy chcesz sprawdzić komputer.
ru Запустите проверку, когда захотите проверить компьютер.
zh 想检查电脑时随时运行扫描。
ja パソコンを調べたいときはスキャンを実行してください。
@@ ✔  Sei protetto
en ✔  You are protected
es ✔  Estás protegido
fr ✔  Vous êtes protégé
de ✔  Du bist geschützt
pt ✔  Você está protegido
pl ✔  Jesteś chroniony
ru ✔  Вы защищены
zh ✔  你已受保护
ja ✔  保護されています
@@ Ultimo controllo automatico: {0}
en Last automatic check: {0}
es Último control automático: {0}
fr Dernier contrôle automatique : {0}
de Letzte automatische Prüfung: {0}
pt Último controle automático: {0}
pl Ostatnia automatyczna kontrola: {0}
ru Последняя автоматическая проверка: {0}
zh 上次自动检查：{0}
ja 最終自動チェック: {0}
@@ Programma appena aggiornato alla versione {0}.
en The program has just been updated to version {0}.
es El programa se acaba de actualizar a la versión {0}.
fr Le programme vient d'être mis à jour vers la version {0}.
de Programm wurde gerade auf Version {0} aktualisiert.
pt O programa acabou de ser atualizado para a versão {0}.
pl Program właśnie zaktualizowano do wersji {0}.
ru Программа только что обновлена до версии {0}.
zh 程序刚刚更新到版本 {0}。
ja プログラムはバージョン {0} に更新されました。
@@ Dettagli
en Details
es Detalles
fr Détails
de Details
pt Detalhes
pl Szczegóły
ru Подробности
zh 详细信息
ja 詳細
@@ Salva rapporto...
en Save report...
es Guardar informe...
fr Enregistrer le rapport...
de Bericht speichern...
pt Salvar relatório...
pl Zapisz raport...
ru Сохранить отчёт...
zh 保存报告...
ja レポートを保存...
@@ Cancella cronologia
en Clear history
es Borrar historial
fr Effacer l'historique
de Verlauf löschen
pt Limpar histórico
pl Wyczyść historię
ru Очистить историю
zh 清除历史记录
ja 履歴を消去
@@ Aggiornamenti di oggi: {0}
en Updates today: {0}
es Actualizaciones de hoy: {0}
fr Mises à jour du jour : {0}
de Updates heute: {0}
pt Atualizações de hoje: {0}
pl Dzisiejsze aktualizacje: {0}
ru Обновления за сегодня: {0}
zh 今日更新：{0}
ja 今日の更新: {0}
@@   (ultimo alle {0})
en   (last at {0})
es   (la última a las {0})
fr   (la dernière à {0})
de   (zuletzt um {0})
pt   (a última às {0})
pl   (ostatnia o {0})
ru   (последнее в {0})
zh   （最近一次 {0}）
ja   （最終: {0}）
@@ Testo
en Text
es Texto
fr Texte
de Text
pt Texto
pl Tekst
ru Текст
zh 文本
ja テキスト
@@ Rapporto
en Report
es Informe
fr Rapport
de Bericht
pt Relatório
pl Raport
ru Отчёт
zh 报告
ja レポート
@@ Cancellare tutta la cronologia?
en Delete the whole history?
es ¿Borrar todo el historial?
fr Effacer tout l'historique ?
de Gesamten Verlauf löschen?
pt Apagar todo o histórico?
pl Usunąć całą historię?
ru Удалить всю историю?
zh 要清除全部历史记录吗？
ja 履歴をすべて消去しますか？
@@ File segnalati che NON sono stati spostati. Decidi tu: se ti fidi segnalalo come sicuro, altrimenti mettilo in quarantena o eliminalo.
en Flagged files that have NOT been moved. You decide: if you trust a file mark it as safe, otherwise quarantine or delete it.
es Archivos señalados que NO se han movido. Tú decides: si confías, márcalo como seguro; si no, ponlo en cuarentena o elimínalo.
fr Fichiers signalés qui n'ont PAS été déplacés. À vous de décider : si vous avez confiance, marquez-le comme sûr, sinon mettez-le en quarantaine ou supprimez-le.
de Gemeldete Dateien, die NICHT verschoben wurden. Du entscheidest: Vertraust du ihr, markiere sie als sicher, sonst Quarantäne oder löschen.
pt Arquivos sinalizados que NÃO foram movidos. Você decide: se confiar, marque como seguro; senão, coloque em quarentena ou exclua.
pl Zgłoszone pliki, które NIE zostały przeniesione. Ty decydujesz: jeśli ufasz, oznacz jako bezpieczny, w przeciwnym razie przenieś do kwarantanny lub usuń.
ru Отмеченные файлы, которые НЕ перемещены. Решать вам: если доверяете — отметьте как безопасный, иначе поместите в карантин или удалите.
zh 被提示但“未移动”的文件。由你决定：信任就标记为安全，否则隔离或删除。
ja 通知されたが移動していないファイルです。信頼できるなら安全とマークし、そうでなければ隔離または削除してください。
@@ Cosa e' stato rilevato
en What was detected
es Qué se ha detectado
fr Ce qui a été détecté
de Was erkannt wurde
pt O que foi detectado
pl Co wykryto
ru Что обнаружено
zh 检测到的内容
ja 検出内容
@@ Data
en Date
es Fecha
fr Date
de Datum
pt Data
pl Data
ru Дата
zh 日期
ja 日付
@@ File
en File
es Archivo
fr Fichier
de Datei
pt Arquivo
pl Plik
ru Файл
zh 文件
ja ファイル
@@ Fonte
en Source
es Fuente
fr Source
de Quelle
pt Fonte
pl Źródło
ru Источник
zh 来源
ja 情報元
@@ Perche' non isolato
en Why it was not isolated
es Por qué no se aisló
fr Pourquoi non isolé
de Warum nicht isoliert
pt Por que não foi isolado
pl Dlaczego nie odizolowano
ru Почему не изолирован
zh 未隔离原因
ja 隔離しなかった理由
@@ E' sicuro
en It is safe
es Es seguro
fr Il est sûr
de Ist sicher
pt É seguro
pl Jest bezpieczny
ru Он безопасен
zh 它是安全的
ja 安全です
@@ Metti in quarantena
en Quarantine
es Poner en cuarentena
fr Mettre en quarantaine
de In Quarantäne
pt Pôr em quarentena
pl Do kwarantanny
ru В карантин
zh 隔离
ja 隔離する
@@ Apri cartella
en Open folder
es Abrir carpeta
fr Ouvrir le dossier
de Ordner öffnen
pt Abrir pasta
pl Otwórz folder
ru Открыть папку
zh 打开文件夹
ja フォルダーを開く
@@ Elimina file
en Delete file
es Eliminar archivo
fr Supprimer le fichier
de Datei löschen
pt Excluir arquivo
pl Usuń plik
ru Удалить файл
zh 删除文件
ja ファイルを削除
@@ Chiudi
en Close
es Cerrar
fr Fermer
de Schließen
pt Fechar
pl Zamknij
ru Закрыть
zh 关闭
ja 閉じる
@@ File sospetti ({0})
en Suspicious files ({0})
es Archivos sospechosos ({0})
fr Fichiers suspects ({0})
de Verdächtige Dateien ({0})
pt Arquivos suspeitos ({0})
pl Podejrzane pliki ({0})
ru Подозрительные файлы ({0})
zh 可疑文件（{0}）
ja 不審なファイル（{0}）
@@ Seleziona prima un file.
en Select a file first.
es Selecciona primero un archivo.
fr Sélectionnez d'abord un fichier.
de Wähle zuerst eine Datei.
pt Selecione primeiro um arquivo.
pl Najpierw zaznacz plik.
ru Сначала выберите файл.
zh 请先选择一个文件。
ja 先にファイルを選択してください。
@@ Segnare come sicuri {0} file? Non verranno piu' segnalati.
en Mark the selected files ({0}) as safe? They will not be flagged again.
es ¿Marcar como seguros los archivos seleccionados ({0})? No se volverán a señalar.
fr Marquer comme sûrs les fichiers sélectionnés ({0}) ? Ils ne seront plus signalés.
de Ausgewählte Dateien ({0}) als sicher markieren? Sie werden nicht mehr gemeldet.
pt Marcar como seguros os arquivos selecionados ({0})? Não serão mais sinalizados.
pl Oznaczyć jako bezpieczne (plików: {0})? Nie będą już zgłaszane.
ru Отметить как безопасные (файлов: {0})? Они больше не будут отмечаться.
zh 将 {0} 个文件标记为安全？以后不再提示。
ja {0} 個のファイルを安全とマークしますか？今後は通知されません。
@@ Mettere in quarantena {0} file?
en Move the selected files ({0}) to quarantine?
es ¿Poner en cuarentena los archivos seleccionados ({0})?
fr Mettre en quarantaine les fichiers sélectionnés ({0}) ?
de Ausgewählte Dateien ({0}) in Quarantäne verschieben?
pt Colocar em quarentena os arquivos selecionados ({0})?
pl Przenieść do kwarantanny (plików: {0})?
ru Поместить в карантин (файлов: {0})?
zh 将 {0} 个文件移入隔离区？
ja {0} 個のファイルを隔離しますか？
@@ Eliminare DEFINITIVAMENTE {0} file? Non si puo' annullare.
en PERMANENTLY delete the selected files ({0})? This cannot be undone.
es ¿Eliminar DEFINITIVAMENTE los archivos seleccionados ({0})? No se puede deshacer.
fr Supprimer DÉFINITIVEMENT les fichiers sélectionnés ({0}) ? Action irréversible.
de Ausgewählte Dateien ({0}) ENDGÜLTIG löschen? Das lässt sich nicht rückgängig machen.
pt Excluir DEFINITIVAMENTE os arquivos selecionados ({0})? Não é possível desfazer.
pl TRWALE usunąć (plików: {0})? Tego nie da się cofnąć.
ru БЕЗВОЗВРАТНО удалить (файлов: {0})? Отменить будет нельзя.
zh 要“永久删除” {0} 个文件吗？此操作无法撤销。
ja {0} 個のファイルを完全に削除しますか？元に戻せません。
@@ Conferma
en Confirm
es Confirmar
fr Confirmation
de Bestätigen
pt Confirmar
pl Potwierdzenie
ru Подтверждение
zh 确认
ja 確認
@@ {0}: e' un file di Windows, non lo tocco
en {0}: it is a Windows file, I will not touch it
es {0}: es un archivo de Windows, no lo toco
fr {0} : c'est un fichier Windows, je n'y touche pas
de {0}: eine Windows-Datei, die fasse ich nicht an
pt {0}: é um arquivo do Windows, não vou mexer
pl {0}: to plik Windows, nie ruszam go
ru {0}: это файл Windows, я его не трогаю
zh {0}：这是 Windows 文件，不做处理
ja {0}: Windows のファイルのため操作しません
@@  (serve l'amministratore, oppure il file e' in uso)
en  (administrator rights needed, or the file is in use)
es  (se necesita administrador, o el archivo está en uso)
fr  (droits d'administrateur requis, ou fichier en cours d'utilisation)
de  (Administratorrechte nötig oder Datei wird verwendet)
pt  (é preciso ser administrador, ou o arquivo está em uso)
pl  (potrzebne uprawnienia administratora lub plik jest w użyciu)
ru  (нужны права администратора или файл используется)
zh  （需要管理员权限，或文件正在使用）
ja  （管理者権限が必要か、ファイルが使用中です）
@@ Seleziona prima una riga.
en Select a row first.
es Selecciona primero una fila.
fr Sélectionnez d'abord une ligne.
de Wähle zuerst eine Zeile.
pt Selecione primeiro uma linha.
pl Najpierw zaznacz wiersz.
ru Сначала выберите строку.
zh 请先选择一行。
ja 先に行を選択してください。
@@ {0} del {1}
en {0} - {1}
es {0} del {1}
fr {0} du {1}
de {0} vom {1}
pt {0} de {1}
pl {0} z {1}
ru {0} от {1}
zh {0}（{1}）
ja {0}（{1}）
@@ Percorso: {0}
en Path: {0}
es Ruta: {0}
fr Chemin : {0}
de Pfad: {0}
pt Caminho: {0}
pl Ścieżka: {0}
ru Путь: {0}
zh 路径：{0}
ja パス: {0}
@@ * {0}\n    rilevato: {1}\n    esito: {2}
en * {0}\n    detected: {1}\n    outcome: {2}
es * {0}\n    detectado: {1}\n    resultado: {2}
fr * {0}\n    détecté : {1}\n    résultat : {2}
de * {0}\n    erkannt: {1}\n    Ergebnis: {2}
pt * {0}\n    detectado: {1}\n    resultado: {2}
pl * {0}\n    wykryto: {1}\n    wynik: {2}
ru * {0}\n    обнаружено: {1}\n    результат: {2}
zh * {0}\n    检测到：{1}\n    结果：{2}
ja * {0}\n    検出: {1}\n    結果: {2}
@@ Nessun file segnalato.
en No files flagged.
es Ningún archivo señalado.
fr Aucun fichier signalé.
de Keine Dateien gemeldet.
pt Nenhum arquivo sinalizado.
pl Brak zgłoszonych plików.
ru Отмеченных файлов нет.
zh 没有被提示的文件。
ja 通知されたファイルはありません。
@@ Lingua:
en Language:
es Idioma:
fr Langue :
de Sprache:
pt Idioma:
pl Język:
ru Язык:
zh 语言：
ja 言語:
@@ Programmi in esecuzione
en Running programs
es Programas en ejecución
fr Programmes en cours
de Laufende Programme
pt Programas em execução
pl Działające programy
ru Запущенные программы
zh 正在运行的程序
ja 実行中のプログラム
@@ Pulizia file temporanei
en Temporary file cleanup
es Limpieza de archivos temporales
fr Nettoyage des fichiers temporaires
de Temporäre Dateien bereinigen
pt Limpeza de arquivos temporários
pl Czyszczenie plików tymczasowych
ru Очистка временных файлов
zh 清理临时文件
ja 一時ファイルのクリーンアップ
@@ Estensioni del browser
en Browser extensions
es Extensiones del navegador
fr Extensions du navigateur
de Browser-Erweiterungen
pt Extensões do navegador
pl Rozszerzenia przeglądarki
ru Расширения браузера
zh 浏览器扩展
ja ブラウザー拡張機能
@@ Protezione cartelle
en Folder protection
es Protección de carpetas
fr Protection des dossiers
de Ordnerschutz
pt Proteção de pastas
pl Ochrona folderów
ru Защита папок
zh 文件夹保护
ja フォルダー保護
@@ Protezione web
en Web protection
es Protección web
fr Protection web
de Web-Schutz
pt Proteção web
pl Ochrona sieci
ru Веб-защита
zh 网页保护
ja Web 保護
@@ Scegli uno strumento.
en Choose a tool.
es Elige una herramienta.
fr Choisissez un outil.
de Wähle ein Werkzeug.
pt Escolha uma ferramenta.
pl Wybierz narzędzie.
ru Выберите инструмент.
zh 请选择一个工具。
ja ツールを選んでください。
@@ Questo strumento funziona solo su Windows.
en This tool works only on Windows.
es Esta herramienta solo funciona en Windows.
fr Cet outil ne fonctionne que sous Windows.
de Dieses Werkzeug funktioniert nur unter Windows.
pt Esta ferramenta só funciona no Windows.
pl To narzędzie działa tylko w Windows.
ru Этот инструмент работает только в Windows.
zh 该工具仅在 Windows 上可用。
ja このツールは Windows でのみ動作します。
@@ Scegli il file da analizzare
en Choose the file to analyze
es Elige el archivo a analizar
fr Choisissez le fichier à analyser
de Datei zum Analysieren wählen
pt Escolha o arquivo a analisar
pl Wybierz plik do analizy
ru Выберите файл для анализа
zh 选择要分析的文件
ja 解析するファイルを選択
@@ Controllo in corso, attendi...
en Check in progress, please wait...
es Revisión en curso, espera...
fr Contrôle en cours, patientez...
de Prüfung läuft, bitte warten...
pt Verificação em andamento, aguarde...
pl Trwa sprawdzanie, poczekaj...
ru Идёт проверка, подождите...
zh 正在检查，请稍候...
ja 確認中です。お待ちください...
@@ Non sono riuscito a completare il controllo.
en I could not complete the check.
es No he podido completar la revisión.
fr Je n'ai pas pu terminer le contrôle.
de Ich konnte die Prüfung nicht abschließen.
pt Não consegui concluir a verificação.
pl Nie udało się dokończyć sprawdzania.
ru Не удалось завершить проверку.
zh 未能完成检查。
ja 確認を完了できませんでした。
@@ NON firmato
en NOT signed
es SIN firma
fr NON signé
de NICHT signiert
pt SEM assinatura
pl BEZ podpisu
ru БЕЗ подписи
zh 未签名
ja 署名なし
@@ Controllo
en Check
es Control
fr Contrôle
de Prüfung
pt Controle
pl Kontrola
ru Проверка
zh 检查项
ja 項目
@@ Dettaglio
en Details
es Detalle
fr Détail
de Details
pt Detalhe
pl Szczegół
ru Подробности
zh 详情
ja 詳細
@@ Esito
en Outcome
es Resultado
fr Résultat
de Ergebnis
pt Resultado
pl Wynik
ru Результат
zh 结果
ja 結果
@@ ⚠ Attenzione
en ⚠ Warning
es ⚠ Atención
fr ⚠ Attention
de ⚠ Achtung
pt ⚠ Atenção
pl ⚠ Uwaga
ru ⚠ Внимание
zh ⚠ 注意
ja ⚠ 注意
@@ ✔ OK
en ✔ OK
es ✔ OK
fr ✔ OK
de ✔ OK
pt ✔ OK
pl ✔ OK
ru ✔ OK
zh ✔ 正常
ja ✔ OK
@@ Controllo del PC: {0} punti da sistemare.
en PC check: {0} things to fix.
es Revisión del PC: {0} puntos por arreglar.
fr Contrôle du PC : {0} points à corriger.
de PC-Prüfung: {0} Punkte zu beheben.
pt Verificação do PC: {0} pontos para corrigir.
pl Kontrola komputera: punkty do poprawienia: {0}.
ru Проверка ПК: пунктов, требующих внимания: {0}.
zh 电脑检查：有 {0} 项需要处理。
ja PC チェック: 対処が必要な項目が {0} 件あります。
@@ Firma
en Signature
es Firma
fr Signature
de Signatur
pt Assinatura
pl Podpis
ru Подпись
zh 签名
ja 署名
@@ Nome
en Name
es Nombre
fr Nom
de Name
pt Nome
pl Nazwa
ru Имя
zh 名称
ja 名前
@@ Percorso
en Path
es Ruta
fr Chemin
de Pfad
pt Caminho
pl Ścieżka
ru Путь
zh 路径
ja パス
@@ Stato
en Status
es Estado
fr État
de Status
pt Estado
pl Stan
ru Состояние
zh 状态
ja 状態
@@ Programmi che partono con Windows. Controlla quelli NON firmati.
en Programs that start with Windows. Check the NOT signed ones.
es Programas que arrancan con Windows. Revisa los que NO están firmados.
fr Programmes qui démarrent avec Windows. Vérifiez ceux qui ne sont PAS signés.
de Programme, die mit Windows starten. Prüfe die NICHT signierten.
pt Programas que iniciam com o Windows. Confira os SEM assinatura.
pl Programy uruchamiane z Windows. Sprawdź te BEZ podpisu.
ru Программы, запускающиеся вместе с Windows. Проверьте те, что БЕЗ подписи.
zh 随 Windows 启动的程序。请检查未签名的项目。
ja Windows と一緒に起動するプログラムです。署名のないものを確認してください。
@@ Disattiva
en Disable
es Desactivar
fr Désactiver
de Deaktivieren
pt Desativar
pl Wyłącz
ru Отключить
zh 禁用
ja 無効化
@@ Riattiva
en Enable
es Reactivar
fr Réactiver
de Aktivieren
pt Reativar
pl Włącz ponownie
ru Включить снова
zh 重新启用
ja 再有効化
@@ Scansiona il file
en Scan the file
es Analizar el archivo
fr Analyser le fichier
de Datei scannen
pt Verificar o arquivo
pl Skanuj plik
ru Проверить файл
zh 扫描该文件
ja ファイルをスキャン
@@ Blocca i siti pericolosi noti usando un servizio pubblico di filtraggio: le richieste dei nomi dei siti passano da li'.
en Blocks known dangerous sites using a public filtering service: requests for site names go through it.
es Bloquea los sitios peligrosos conocidos con un servicio público de filtrado: las consultas de nombres de sitios pasan por él.
fr Bloque les sites dangereux connus grâce à un service public de filtrage : les demandes de noms de sites passent par lui.
de Blockiert bekannte gefährliche Seiten über einen öffentlichen Filterdienst: Anfragen nach Seitennamen laufen darüber.
pt Bloqueia sites perigosos conhecidos usando um serviço público de filtragem: as consultas de nomes de sites passam por ele.
pl Blokuje znane niebezpieczne strony przez publiczną usługę filtrującą: zapytania o nazwy stron przechodzą przez nią.
ru Блокирует известные опасные сайты через общедоступный сервис фильтрации: запросы имён сайтов идут через него.
zh 使用公共过滤服务拦截已知危险网站：网站域名查询将经由该服务。
ja 公開フィルタリングサービスで既知の危険なサイトをブロックします。サイト名の問い合わせはそのサービスを経由します。
@@ Impedisce ai programmi sconosciuti di modificare Documenti, Immagini e altre cartelle. Puo' bloccare anche giochi o programmi legittimi.
en Prevents unknown programs from changing Documents, Pictures and other folders. It may also block legitimate games or programs.
es Impide que programas desconocidos modifiquen Documentos, Imágenes y otras carpetas. También puede bloquear juegos o programas legítimos.
fr Empêche les programmes inconnus de modifier Documents, Images et d'autres dossiers. Peut aussi bloquer des jeux ou des programmes légitimes.
de Hindert unbekannte Programme daran, Dokumente, Bilder und andere Ordner zu ändern. Kann auch seriöse Spiele oder Programme blockieren.
pt Impede programas desconhecidos de alterar Documentos, Imagens e outras pastas. Pode bloquear também jogos ou programas legítimos.
pl Nie pozwala nieznanym programom zmieniać Dokumentów, Obrazów i innych folderów. Może też blokować legalne gry lub programy.
ru Не даёт неизвестным программам изменять «Документы», «Изображения» и другие папки. Может блокировать и обычные игры или программы.
zh 阻止未知程序修改“文档”“图片”等文件夹。也可能拦截正常的游戏或程序。
ja 未知のプログラムがドキュメントやピクチャなどのフォルダーを変更するのを防ぎます。正規のゲームやプログラムがブロックされることもあります。
@@ Attiva
en Turn on
es Activar
fr Activer
de Einschalten
pt Ativar
pl Włącz
ru Включить
zh 开启
ja 有効にする
@@ Informazione
en Information
es Información
fr Information
de Information
pt Informação
pl Informacja
ru Информация
zh 提示
ja 情報
@@ Risultato
en Result
es Resultado
fr Résultat
de Ergebnis
pt Resultado
pl Wynik
ru Результат
zh 结果
ja 結果
@@ Analisi del file.
en File analysis.
es Análisis del archivo.
fr Analyse du fichier.
de Dateianalyse.
pt Análise do arquivo.
pl Analiza pliku.
ru Анализ файла.
zh 文件分析。
ja ファイル解析。
@@ Browser
en Browser
es Navegador
fr Navigateur
de Browser
pt Navegador
pl Przeglądarka
ru Браузер
zh 浏览器
ja ブラウザー
@@ Cosa puo' fare
en What it can do
es Qué puede hacer
fr Ce qu'elle peut faire
de Was sie darf
pt O que pode fazer
pl Co potrafi
ru Что умеет
zh 能做什么
ja できること
@@ Estensione
en Extension
es Extensión
fr Extension
de Erweiterung
pt Extensão
pl Rozszerzenie
ru Расширение
zh 扩展
ja 拡張機能
@@ Rischio
en Risk
es Riesgo
fr Risque
de Risiko
pt Risco
pl Ryzyko
ru Риск
zh 风险
ja リスク
@@ {0} estensioni. Rimuovi dal browser quelle che non riconosci.
en Extensions: {0}. Remove from your browser the ones you do not recognise.
es Extensiones: {0}. Quita del navegador las que no reconozcas.
fr Extensions : {0}. Supprimez du navigateur celles que vous ne reconnaissez pas.
de Erweiterungen: {0}. Entferne im Browser die, die du nicht kennst.
pt Extensões: {0}. Remova do navegador as que você não reconhece.
pl Rozszerzenia: {0}. Usuń z przeglądarki te, których nie rozpoznajesz.
ru Расширений: {0}. Удалите из браузера те, что вам незнакомы.
zh 共 {0} 个扩展。请在浏览器中删除你不认识的扩展。
ja 拡張機能 {0} 件。身に覚えのないものはブラウザーから削除してください。
@@ Nessuna estensione trovata.
en No extensions found.
es No se ha encontrado ninguna extensión.
fr Aucune extension trouvée.
de Keine Erweiterung gefunden.
pt Nenhuma extensão encontrada.
pl Nie znaleziono rozszerzeń.
ru Расширения не найдены.
zh 未发现任何扩展。
ja 拡張機能は見つかりませんでした。
@@ Programma e indirizzo
en Program and address
es Programa y dirección
fr Programme et adresse
de Programm und Adresse
pt Programa e endereço
pl Program i adres
ru Программа и адрес
zh 程序与地址
ja プログラムとアドレス
@@ {0} connessioni attive (in cima quelle di programmi senza firma).
en Active connections: {0} (those of unsigned programs are at the top).
es Conexiones activas: {0} (arriba, las de programas sin firma).
fr Connexions actives : {0} (en haut, celles des programmes non signés).
de Aktive Verbindungen: {0} (oben die von unsignierten Programmen).
pt Conexões ativas: {0} (no topo, as de programas sem assinatura).
pl Aktywne połączenia: {0} (na górze te od programów bez podpisu).
ru Активных подключений: {0} (сверху — от программ без подписи).
zh {0} 个活动连接（无签名程序的连接排在最前）。
ja アクティブな接続 {0} 件（署名のないプログラムの接続が上に表示されます）。
@@ Programmi in esecuzione (in cima quelli senza firma valida).
en Running programs (those without a valid signature are at the top).
es Programas en ejecución (arriba, los que no tienen firma válida).
fr Programmes en cours (en haut, ceux sans signature valide).
de Laufende Programme (oben die ohne gültige Signatur).
pt Programas em execução (no topo, os sem assinatura válida).
pl Działające programy (na górze te bez ważnego podpisu).
ru Запущенные программы (сверху — без действительной подписи).
zh 正在运行的程序（无有效签名的排在最前）。
ja 実行中のプログラム（有効な署名のないものが上に表示されます）。
@@ File temporaneo
en Temporary file
es Archivo temporal
fr Fichier temporaire
de Temporäre Datei
pt Arquivo temporário
pl Plik tymczasowy
ru Временный файл
zh 临时文件
ja 一時ファイル
@@ {0} file temporanei piu' vecchi di un giorno: {1} recuperabili.
en Temporary files older than one day: {0} ({1} can be freed).
es Archivos temporales de más de un día: {0} (se pueden liberar {1}).
fr Fichiers temporaires de plus d'un jour : {0} ({1} à libérer).
de Temporäre Dateien älter als ein Tag: {0} ({1} können frei werden).
pt Arquivos temporários com mais de um dia: {0} ({1} a liberar).
pl Pliki tymczasowe starsze niż dzień: {0}, do zwolnienia: {1}.
ru Временных файлов старше суток: {0}, можно освободить {1}.
zh 超过一天的临时文件 {0} 个：可释放 {1}。
ja 1日より古い一時ファイル {0} 件: {1} を解放できます。
@@ Elimina questi file temporanei
en Delete these temporary files
es Eliminar estos archivos temporales
fr Supprimer ces fichiers temporaires
de Diese temporären Dateien löschen
pt Excluir estes arquivos temporários
pl Usuń te pliki tymczasowe
ru Удалить эти временные файлы
zh 删除这些临时文件
ja これらの一時ファイルを削除
@@ Cambiare le impostazioni di rete?
en Change the network settings?
es ¿Cambiar la configuración de red?
fr Modifier les paramètres réseau ?
de Netzwerkeinstellungen ändern?
pt Alterar as configurações de rede?
pl Zmienić ustawienia sieci?
ru Изменить настройки сети?
zh 要更改网络设置吗？
ja ネットワーク設定を変更しますか？
@@ Cambiare la protezione delle cartelle di Windows?
en Change Windows folder protection?
es ¿Cambiar la protección de carpetas de Windows?
fr Modifier la protection des dossiers de Windows ?
de Windows-Ordnerschutz ändern?
pt Alterar a proteção de pastas do Windows?
pl Zmienić ochronę folderów Windows?
ru Изменить защиту папок Windows?
zh 要更改 Windows 文件夹保护吗？
ja Windows のフォルダー保護を変更しますか？
@@ Windows chiedera' il permesso di amministratore.
en Windows will ask for administrator permission.
es Windows pedirá permiso de administrador.
fr Windows demandera l'autorisation d'administrateur.
de Windows wird nach Administratorrechten fragen.
pt O Windows pedirá permissão de administrador.
pl Windows poprosi o uprawnienia administratora.
ru Windows запросит права администратора.
zh Windows 会请求管理员权限。
ja Windows が管理者の許可を求めます。
@@ Scaricata la versione {0} del programma.
en Downloaded version {0} of the program.
es Descargada la versión {0} del programa.
fr Version {0} du programme téléchargée.
de Version {0} des Programms heruntergeladen.
pt Versão {0} do programa baixada.
pl Pobrano wersję {0} programu.
ru Загружена версия программы {0}.
zh 已下载程序版本 {0}。
ja プログラムのバージョン {0} をダウンロードしました。
@@ Falsi allarmi verificati: tolti dai File sospetti {0} file.
en Verified false alarms: files removed from Suspicious files: {0}.
es Falsas alarmas verificadas: archivos quitados de Archivos sospechosos: {0}.
fr Fausses alertes vérifiées : fichiers retirés des Fichiers suspects : {0}.
de Geprüfte Fehlalarme: aus Verdächtige Dateien entfernt: {0}.
pt Falsos alarmes verificados: arquivos removidos de Arquivos suspeitos: {0}.
pl Zweryfikowane fałszywe alarmy: z Podejrzanych plików usunięto {0}.
ru Проверенные ложные срабатывания: из «Подозрительных файлов» убрано: {0}.
zh 已核实的误报：从“可疑文件”中移除了 {0} 个文件。
ja 確認済みの誤検出: 不審なファイルから {0} 件を削除しました。
@@ Falsi allarmi verificati: {0} file in quarantena si possono ripristinare.
en Verified false alarms: quarantined files that can be restored: {0}.
es Falsas alarmas verificadas: archivos en cuarentena que se pueden restaurar: {0}.
fr Fausses alertes vérifiées : fichiers en quarantaine à restaurer : {0}.
de Geprüfte Fehlalarme: wiederherstellbare Dateien in Quarantäne: {0}.
pt Falsos alarmes verificados: arquivos em quarentena que podem ser restaurados: {0}.
pl Zweryfikowane fałszywe alarmy: pliki w kwarantannie do przywrócenia: {0}.
ru Проверенные ложные срабатывания: можно восстановить из карантина: {0}.
zh 已核实的误报：隔离区中有 {0} 个文件可以还原。
ja 確認済みの誤検出: 隔離中の {0} 件を復元できます。
@@ Controllo se c'è una versione nuova del programma...
en Checking whether there is a new version of the program...
es Compruebo si hay una versión nueva del programa...
fr Je vérifie s'il existe une nouvelle version du programme...
de Ich prüfe, ob es eine neue Programmversion gibt...
pt Verificando se há uma versão nova do programa...
pl Sprawdzam, czy jest nowa wersja programu...
ru Проверяю, есть ли новая версия программы...
zh 正在检查程序是否有新版本...
ja プログラムの新しいバージョンを確認しています...
@@ Nuova versione {0}: la installo, mi riavvio e poi aggiorno il resto.
en New version {0}: installing it, restarting and then updating the rest.
es Nueva versión {0}: la instalo, me reinicio y luego actualizo lo demás.
fr Nouvelle version {0} : je l'installe, je redémarre puis je mets à jour le reste.
de Neue Version {0}: Ich installiere sie, starte neu und aktualisiere dann den Rest.
pt Nova versão {0}: vou instalar, reiniciar e depois atualizar o resto.
pl Nowa wersja {0}: instaluję ją, uruchomię się ponownie i zaktualizuję resztę.
ru Новая версия {0}: устанавливаю, перезапускаюсь и обновляю остальное.
zh 新版本 {0}：正在安装、重启，然后更新其余内容。
ja 新しいバージョン {0}: インストールして再起動し、残りを更新します。
@@ Mio Antivirus si e' aggiornato alla versione {0}.
en Mio Antivirus has been updated to version {0}.
es Mio Antivirus se ha actualizado a la versión {0}.
fr Mio Antivirus a été mis à jour vers la version {0}.
de Mio Antivirus wurde auf Version {0} aktualisiert.
pt O Mio Antivirus foi atualizado para a versão {0}.
pl Mio Antivirus zaktualizował się do wersji {0}.
ru Mio Antivirus обновился до версии {0}.
zh Mio Antivirus 已更新到版本 {0}。
ja Mio Antivirus はバージョン {0} に更新されました。
@@ Dimensione
en Size
es Tamaño
fr Taille
de Größe
pt Tamanho
pl Rozmiar
ru Размер
zh 大小
ja サイズ
@@ Impronta
en Fingerprint
es Huella
fr Empreinte
de Fingerabdruck
pt Impressão digital
pl Odcisk
ru Отпечаток
zh 指纹
ja 指紋
@@ Firma digitale
en Digital signature
es Firma digital
fr Signature numérique
de Digitale Signatur
pt Assinatura digital
pl Podpis cyfrowy
ru Цифровая подпись
zh 数字签名
ja デジタル署名
@@ assente o non valida
en missing or invalid
es ausente o no válida
fr absente ou non valide
de fehlt oder ungültig
pt ausente ou inválida
pl brak lub nieważny
ru отсутствует или недействительна
zh 缺失或无效
ja なし、または無効
@@ incompleta: file troppo complesso
en incomplete: file too complex
es incompleta: archivo demasiado complejo
fr incomplète : fichier trop complexe
de unvollständig: Datei zu komplex
pt incompleta: arquivo complexo demais
pl niepełna: plik zbyt złożony
ru неполная: файл слишком сложный
zh 未完成：文件过于复杂
ja 不完全: ファイルが複雑すぎます
@@ MINACCIA: {0}
en THREAT: {0}
es AMENAZA: {0}
fr MENACE : {0}
de BEDROHUNG: {0}
pt AMEAÇA: {0}
pl ZAGROŻENIE: {0}
ru УГРОЗА: {0}
zh 威胁：{0}
ja 脅威: {0}
@@ non riuscita
en failed
es fallida
fr échec
de fehlgeschlagen
pt falhou
pl nieudana
ru не удалась
zh 失败
ja 失敗
@@ motore non disponibile: usa la scansione
en engine not available: use a scan
es motor no disponible: usa el análisis
fr moteur indisponible : utilisez l'analyse
de Engine nicht verfügbar: nutze den Scan
pt motor indisponível: use a verificação
pl silnik niedostępny: użyj skanowania
ru движок недоступен: используйте проверку
zh 引擎不可用：请使用扫描
ja エンジンが使えません: スキャンを使ってください
@@ non controlla questo tipo di file (o è troppo grande)
en does not check this type of file (or it is too large)
es no revisa este tipo de archivo (o es demasiado grande)
fr ne vérifie pas ce type de fichier (ou il est trop volumineux)
de prüft diesen Dateityp nicht (oder Datei zu groß)
pt não verifica este tipo de arquivo (ou é grande demais)
pl nie sprawdza tego typu plików (lub plik za duży)
ru этот тип файлов не проверяется (или файл слишком большой)
zh 不检查此类型文件（或文件过大）
ja この種類のファイルは検査しません（または大きすぎます）
@@ non riuscito
en failed
es fallido
fr échec
de fehlgeschlagen
pt falhou
pl nieudane
ru не удалось
zh 失败
ja 失敗
@@ Elenchi di minacce
en Threat lists
es Listas de amenazas
fr Listes de menaces
de Bedrohungslisten
pt Listas de ameaças
pl Listy zagrożeń
ru Списки угроз
zh 威胁列表
ja 脅威リスト
@@ PRESENTE tra le minacce note
en FOUND among known threats
es PRESENTE entre las amenazas conocidas
fr PRÉSENT parmi les menaces connues
de in den bekannten Bedrohungen ENTHALTEN
pt PRESENTE entre as ameaças conhecidas
pl OBECNY wśród znanych zagrożeń
ru ЕСТЬ среди известных угроз
zh 出现在已知威胁中
ja 既知の脅威に含まれています
@@ elenchi non ancora scaricati
en lists not downloaded yet
es listas aún no descargadas
fr listes pas encore téléchargées
de Listen noch nicht heruntergeladen
pt listas ainda não baixadas
pl listy jeszcze niepobrane
ru списки ещё не загружены
zh 列表尚未下载
ja リストはまだダウンロードされていません
@@ Catalogo file legittimi
en Catalogue of legitimate files
es Catálogo de archivos legítimos
fr Catalogue des fichiers légitimes
de Katalog harmloser Dateien
pt Catálogo de arquivos legítimos
pl Katalog bezpiecznych plików
ru Каталог легитимных файлов
zh 合法文件目录
ja 正規ファイルのカタログ
@@ non presente
en not found
es no presente
fr absent
de nicht enthalten
pt não presente
pl nieobecny
ru отсутствует
zh 未列出
ja 該当なし
@@ Falso allarme noto
en Known false alarm
es Falsa alarma conocida
fr Fausse alerte connue
de Bekannter Fehlalarm
pt Falso alarme conhecido
pl Znany fałszywy alarm
ru Известное ложное срабатывание
zh 已知误报
ja 既知の誤検出
@@ sì: il creatore del programma l'ha controllato, è pulito
en yes: the program's creator checked it, it is clean
es sí: el creador del programa lo ha revisado, está limpio
fr oui : le créateur du programme l'a vérifié, il est sain
de ja: der Entwickler hat sie geprüft, sie ist sauber
pt sim: o criador do programa examinou, está limpo
pl tak: twórca programu go sprawdził, jest czysty
ru да: автор программы проверил, файл чистый
zh 是：程序作者已检查，文件干净
ja はい: 作者が確認済みで、安全です
@@ Impronta tra le minacce note
en Fingerprint among known threats
es Huella entre las amenazas conocidas
fr Empreinte parmi les menaces connues
de Fingerabdruck in den bekannten Bedrohungen
pt Impressão entre as ameaças conhecidas
pl Odcisk wśród znanych zagrożeń
ru Отпечаток среди известных угроз
zh 指纹出现在已知威胁中
ja 指紋が既知の脅威に一致
@@ Solo analizzato
en Only analysed
es Solo analizado
fr Seulement analysé
de Nur analysiert
pt Apenas analisado
pl Tylko analiza
ru Только анализ
zh 仅分析
ja 解析のみ
@@ Tempo impiegato
en Time taken
es Tiempo empleado
fr Temps écoulé
de Benötigte Zeit
pt Tempo gasto
pl Czas
ru Затраченное время
zh 用时
ja 所要時間
@@ Analisi file
en File analysis
es Análisis de archivo
fr Analyse de fichier
de Dateianalyse
pt Análise de arquivo
pl Analiza pliku
ru Анализ файла
zh 文件分析
ja ファイル解析
@@ Avvio
en Startup
es Inicio
fr Démarrage
de Start
pt Inicialização
pl Uruchamianie
ru Запуск
zh 启动
ja 起動
@@ Questa voce serve alla protezione del programma.
en This entry is needed for the program's protection.
es Este elemento es necesario para la protección del programa.
fr Cette entrée est nécessaire à la protection du programme.
de Dieser Eintrag wird für den Schutz des Programms benötigt.
pt Este item é necessário para a proteção do programa.
pl Ta pozycja jest potrzebna do ochrony przez program.
ru Эта запись нужна для защиты программой.
zh 该项目是程序提供保护所必需的。
ja この項目はプログラムの保護に必要です。
@@ Alcune voci valgono per tutto il computer: Windows potrebbe chiedere il permesso di amministratore. Continuare?
en Some entries apply to the whole computer: Windows may ask for administrator permission. Continue?
es Algunos elementos afectan a todo el equipo: Windows podría pedir permiso de administrador. ¿Continuar?
fr Certaines entrées concernent tout l'ordinateur : Windows peut demander l'autorisation d'administrateur. Continuer ?
de Manche Einträge gelten für den ganzen Computer: Windows fragt eventuell nach Administratorrechten. Fortfahren?
pt Alguns itens valem para o computador inteiro: o Windows pode pedir permissão de administrador. Continuar?
pl Niektóre pozycje dotyczą całego komputera: Windows może poprosić o uprawnienia administratora. Kontynuować?
ru Некоторые записи действуют на весь компьютер: Windows может запросить права администратора. Продолжить?
zh 部分项目对整台电脑生效：Windows 可能会请求管理员权限。要继续吗？
ja 一部の項目はパソコン全体に適用されます。Windows が管理者の許可を求めることがあります。続行しますか？
@@ Un momento...
en One moment...
es Un momento...
fr Un instant...
de Einen Moment...
pt Um momento...
pl Chwileczkę...
ru Минутку...
zh 请稍候...
ja お待ちください...
@@ {0} non partira' piu' con Windows.
en {0} will no longer start with Windows.
es {0} ya no arrancará con Windows.
fr {0} ne démarrera plus avec Windows.
de {0} startet nicht mehr mit Windows.
pt {0} não vai mais iniciar com o Windows.
pl {0} nie będzie już uruchamiać się z Windows.
ru {0} больше не будет запускаться вместе с Windows.
zh {0} 将不再随 Windows 启动。
ja {0} は今後 Windows と一緒に起動しません。
@@ Chiudere {0} programmi? I dati non salvati andranno persi.
en Close the selected programs ({0})? Unsaved data will be lost.
es ¿Cerrar los programas seleccionados ({0})? Se perderán los datos sin guardar.
fr Fermer les programmes sélectionnés ({0}) ? Les données non enregistrées seront perdues.
de Ausgewählte Programme ({0}) beenden? Nicht gespeicherte Daten gehen verloren.
pt Fechar os programas selecionados ({0})? Os dados não salvos serão perdidos.
pl Zamknąć programy ({0})? Niezapisane dane zostaną utracone.
ru Закрыть программы ({0})? Несохранённые данные будут потеряны.
zh 要关闭 {0} 个程序吗？未保存的数据将丢失。
ja {0} 件のプログラムを終了しますか？保存していないデータは失われます。
@@ Termina
en End task
es Terminar
fr Terminer
de Beenden
pt Encerrar
pl Zakończ
ru Завершить
zh 结束进程
ja 終了させる
@@ Non riesco a chiuderlo: {0}
en I cannot close it: {0}
es No puedo cerrarlo: {0}
fr Impossible de le fermer : {0}
de Ich kann es nicht beenden: {0}
pt Não consigo fechar: {0}
pl Nie mogę tego zamknąć: {0}
ru Не удаётся закрыть: {0}
zh 无法关闭它：{0}
ja 終了できません: {0}
@@ Eliminare {0} file temporanei?
en Delete the temporary files ({0})?
es ¿Eliminar los archivos temporales ({0})?
fr Supprimer les fichiers temporaires ({0}) ?
de Temporäre Dateien ({0}) löschen?
pt Excluir os arquivos temporários ({0})?
pl Usunąć pliki tymczasowe ({0})?
ru Удалить временные файлы ({0})?
zh 要删除 {0} 个临时文件吗？
ja 一時ファイル {0} 件を削除しますか？
@@ Eliminati {0} file, liberati {1}.
en Deleted {0} files, freed {1}.
es Eliminados {0} archivos, liberados {1}.
fr {0} fichiers supprimés, {1} libérés.
de {0} Dateien gelöscht, {1} freigegeben.
pt {0} arquivos excluídos, {1} liberados.
pl Usunięte pliki: {0}, zwolniono {1}.
ru Удалено файлов: {0}, освобождено {1}.
zh 已删除 {0} 个文件，释放 {1}。
ja {0} 件を削除し、{1} を解放しました。
@@ Tasto destro
en Right-click menu
es Botón derecho
fr Clic droit
de Rechtsklick
pt Botão direito
pl Prawy przycisk
ru Правая кнопка мыши
zh 右键菜单
ja 右クリック
@@ Aspetta che finisca l'operazione in corso, poi cambia lingua.
en Wait for the current operation to finish, then change language.
es Espera a que termine la operación en curso y después cambia el idioma.
fr Attendez la fin de l'opération en cours, puis changez de langue.
de Warte, bis der laufende Vorgang fertig ist, und ändere dann die Sprache.
pt Espere a operação em andamento terminar e depois mude o idioma.
pl Poczekaj, aż skończy się bieżąca operacja, potem zmień język.
ru Дождитесь окончания текущей операции, затем смените язык.
zh 请等当前操作完成后再切换语言。
ja 現在の処理が終わるのを待ってから、言語を変更してください。
@@ Sfoglia...
en Browse...
es Examinar...
fr Parcourir...
de Durchsuchen...
pt Procurar...
pl Przeglądaj...
ru Обзор...
zh 浏览...
ja 参照...
@@ Ferma
en Stop
es Detener
fr Arrêter
de Stoppen
pt Parar
pl Zatrzymaj
ru Остановить
zh 停止
ja 停止
@@ Quarantena (0)
en Quarantine (0)
es Cuarentena (0)
fr Quarantaine (0)
de Quarantäne (0)
pt Quarentena (0)
pl Kwarantanna (0)
ru Карантин (0)
zh 隔离区 (0)
ja 隔離 (0)
@@ File sospetti (0)
en Suspicious files (0)
es Archivos sospechosos (0)
fr Fichiers suspects (0)
de Verdächtige Dateien (0)
pt Arquivos suspeitos (0)
pl Podejrzane pliki (0)
ru Подозрительные файлы (0)
zh 可疑文件 (0)
ja 不審なファイル (0)
@@ Sposta in quarantena i selezionati
en Quarantine the selected ones
es Poner en cuarentena los seleccionados
fr Mettre la sélection en quarantaine
de Ausgewählte in Quarantäne
pt Pôr os selecionados em quarentena
pl Przenieś zaznaczone do kwarantanny
ru Выбранные — в карантин
zh 将所选移入隔离区
ja 選択した項目を隔離
@@ La scansione rapida controlla Download, Desktop, cartelle temporanee, AppData, avvio automatico e programmi in esecuzione.
en The quick scan checks Downloads, Desktop, temporary folders, AppData, automatic startup and running programs.
es El análisis rápido revisa Descargas, Escritorio, carpetas temporales, AppData, inicio automático y programas en ejecución.
fr L'analyse rapide vérifie Téléchargements, Bureau, dossiers temporaires, AppData, démarrage automatique et programmes en cours.
de Der Schnellscan prüft Downloads, Desktop, temporäre Ordner, AppData, Autostart und laufende Programme.
pt A verificação rápida confere Downloads, Área de Trabalho, pastas temporárias, AppData, inicialização automática e programas em execução.
pl Szybkie skanowanie sprawdza Pobrane, Pulpit, foldery tymczasowe, AppData, autostart i działające programy.
ru Быстрая проверка охватывает «Загрузки», рабочий стол, временные папки, AppData, автозапуск и запущенные программы.
zh 快速扫描检查下载、桌面、临时文件夹、AppData、自启动项和正在运行的程序。
ja クイックスキャンは、ダウンロード、デスクトップ、一時フォルダー、AppData、自動起動、実行中のプログラムを検査します。
@@ Pronto.
en Ready.
es Listo.
fr Prêt.
de Bereit.
pt Pronto.
pl Gotowe.
ru Готово.
zh 就绪。
ja 準備完了。
@@ Aggiornamenti
en Updates
es Actualizaciones
fr Mises à jour
de Updates
pt Atualizações
pl Aktualizacje
ru Обновления
zh 更新
ja 更新
@@ Annulla
en Cancel
es Cancelar
fr Annuler
de Abbrechen
pt Cancelar
pl Anuluj
ru Отмена
zh 取消
ja キャンセル
@@ Avanzamento
en Progress
es Progreso
fr Progression
de Fortschritt
pt Progresso
pl Postęp
ru Ход выполнения
zh 进度
ja 進行状況
@@ Nessun aggiornamento in corso.
en No update in progress.
es Ninguna actualización en curso.
fr Aucune mise à jour en cours.
de Kein Update im Gange.
pt Nenhuma atualização em andamento.
pl Brak trwającej aktualizacji.
ru Обновление не выполняется.
zh 当前没有进行中的更新。
ja 実行中の更新はありません。
@@ Info
en Info
es Info
fr Infos
de Info
pt Info
pl Informacje
ru О программе
zh 关于
ja 情報
@@ Creatore del programma
en Program creator
es Creador del programa
fr Créateur du programme
de Entwickler des Programms
pt Criador do programa
pl Twórca programu
ru Автор программы
zh 程序作者
ja プログラムの作者
@@ Apri il registro
en Open log
es Abrir el registro
fr Ouvrir le journal
de Protokoll öffnen
pt Abrir o registro
pl Otwórz dziennik
ru Открыть журнал
zh 打开日志
ja ログを開く
@@ Invia segnalazione
en Send report
es Enviar informe
fr Envoyer un signalement
de Bericht senden
pt Enviar relato
pl Wyślij zgłoszenie
ru Отправить сообщение
zh 发送反馈
ja レポートを送信
@@ Cosa non va? Scrivi cosa stavi facendo e cosa è successo.
en What is wrong? Write what you were doing and what happened.
es ¿Qué va mal? Escribe qué estabas haciendo y qué ha pasado.
fr Qu'est-ce qui ne va pas ? Dites ce que vous faisiez et ce qui s'est passé.
de Was stimmt nicht? Schreib, was du gemacht hast und was passiert ist.
pt O que há de errado? Escreva o que você estava fazendo e o que aconteceu.
pl Co jest nie tak? Napisz, co robiłeś i co się stało.
ru Что не так? Напишите, что вы делали и что произошло.
zh 哪里出了问题？请写下你当时在做什么、发生了什么。
ja 何が問題ですか？何をしていて、何が起きたかを書いてください。
@@ Invia
en Send
es Enviar
fr Envoyer
de Senden
pt Enviar
pl Wyślij
ru Отправить
zh 发送
ja 送信
@@ Copia
en Copy
es Copiar
fr Copier
de Kopieren
pt Copiar
pl Kopiuj
ru Копировать
zh 复制
ja コピー
@@ Hai appena inviato una segnalazione: aspetta un minuto.
en You have just sent a report: wait a minute.
es Acabas de enviar un informe: espera un minuto.
fr Vous venez d'envoyer un signalement : patientez une minute.
de Du hast gerade einen Bericht gesendet: warte eine Minute.
pt Você acabou de enviar um relato: espere um minuto.
pl Właśnie wysłałeś zgłoszenie: poczekaj minutę.
ru Вы только что отправили сообщение: подождите минуту.
zh 你刚刚发送过反馈：请等一分钟。
ja レポートを送ったばかりです。1分お待ちください。
@@ Non hai scritto cosa non va. Inviare solo il registro?
en You have not written what is wrong. Send only the log?
es No has escrito qué va mal. ¿Enviar solo el registro?
fr Vous n'avez pas décrit le problème. Envoyer seulement le journal ?
de Du hast nicht geschrieben, was nicht stimmt. Nur das Protokoll senden?
pt Você não escreveu o que há de errado. Enviar só o registro?
pl Nie napisałeś, co jest nie tak. Wysłać sam dziennik?
ru Вы не написали, что не так. Отправить только журнал?
zh 你没有填写问题描述。只发送日志吗？
ja 問題の説明がありません。ログだけを送信しますか？
@@ Invio in corso...
en Sending...
es Enviando...
fr Envoi en cours...
de Wird gesendet...
pt Enviando...
pl Wysyłanie...
ru Отправка...
zh 正在发送...
ja 送信中...
@@ Segnalazione inviata.
en Report sent.
es Informe enviado.
fr Signalement envoyé.
de Bericht gesendet.
pt Relato enviado.
pl Zgłoszenie wysłane.
ru Сообщение отправлено.
zh 反馈已发送。
ja レポートを送信しました。
@@ Segnalazione non inviata: {0}.
en Report not sent: {0}.
es Informe no enviado: {0}.
fr Signalement non envoyé : {0}.
de Bericht nicht gesendet: {0}.
pt Relato não enviado: {0}.
pl Zgłoszenie niewysłane: {0}.
ru Сообщение не отправлено: {0}.
zh 反馈未发送：{0}。
ja レポートを送信できませんでした: {0}。
@@ Non inviata: {0}. Riprova più tardi, oppure premi Copia.
en Not sent: {0}. Try again later, or press Copy.
es No enviado: {0}. Vuelve a intentarlo más tarde o pulsa Copiar.
fr Non envoyé : {0}. Réessayez plus tard ou appuyez sur Copier.
de Nicht gesendet: {0}. Versuche es später erneut oder drücke Kopieren.
pt Não enviado: {0}. Tente mais tarde ou pressione Copiar.
pl Niewysłane: {0}. Spróbuj później albo naciśnij Kopiuj.
ru Не отправлено: {0}. Повторите позже или нажмите «Копировать».
zh 未发送：{0}。请稍后重试，或点击“复制”。
ja 未送信: {0}。後でもう一度試すか、「コピー」を押してください。
@@ Segnalazione inviata, grazie!
en Report sent, thank you!
es ¡Informe enviado, gracias!
fr Signalement envoyé, merci !
de Bericht gesendet, danke!
pt Relato enviado, obrigado!
pl Zgłoszenie wysłane, dziękujemy!
ru Сообщение отправлено, спасибо!
zh 反馈已发送，谢谢！
ja レポートを送信しました。ありがとうございます！
@@ ✔  Segnalazione inviata, grazie!
en ✔  Report sent, thank you!
es ✔  ¡Informe enviado, gracias!
fr ✔  Signalement envoyé, merci !
de ✔  Bericht gesendet, danke!
pt ✔  Relato enviado, obrigado!
pl ✔  Zgłoszenie wysłane, dziękujemy!
ru ✔  Сообщение отправлено, спасибо!
zh ✔  反馈已发送，谢谢！
ja ✔  レポートを送信しました。ありがとうございます！
@@ Chiudi ora
en Close now
es Cerrar ahora
fr Fermer
de Jetzt schließen
pt Fechar agora
pl Zamknij teraz
ru Закрыть сейчас
zh 立即关闭
ja 今すぐ閉じる
@@ Questa finestra si chiude tra 1 secondo.
en This window closes in 1 second.
es Esta ventana se cierra en 1 segundo.
fr Cette fenêtre se ferme dans 1 seconde.
de Dieses Fenster schließt in 1 Sekunde.
pt Esta janela fecha em 1 segundo.
pl To okno zamknie się za 1 sekundę.
ru Это окно закроется через 1 секунду.
zh 此窗口将在 1 秒后关闭。
ja このウィンドウは1秒後に閉じます。
@@ Questa finestra si chiude tra {0} secondi.
en This window closes in {0} s.
es Esta ventana se cierra en {0} s.
fr Cette fenêtre se ferme dans {0} s.
de Dieses Fenster schließt in {0} s.
pt Esta janela fecha em {0} s.
pl To okno zamknie się za {0} s.
ru Это окно закроется через {0} с.
zh 此窗口将在 {0} 秒后关闭。
ja このウィンドウは {0} 秒後に閉じます。
@@ Copiato: puoi incollarlo in un messaggio con Ctrl+V.
en Copied: you can paste it into a message with Ctrl+V.
es Copiado: puedes pegarlo en un mensaje con Ctrl+V.
fr Copié : vous pouvez le coller dans un message avec Ctrl+V.
de Kopiert: mit Strg+V in eine Nachricht einfügen.
pt Copiado: você pode colar numa mensagem com Ctrl+V.
pl Skopiowano: możesz wkleić do wiadomości przez Ctrl+V.
ru Скопировано: вставьте в сообщение через Ctrl+V.
zh 已复制：可用 Ctrl+V 粘贴到消息中。
ja コピーしました。Ctrl+V でメッセージに貼り付けられます。
@@ non installato (rilancia l'installazione)
en not installed (run the installer again)
es no instalado (vuelve a ejecutar la instalación)
fr non installé (relancez l'installation)
de nicht installiert (Installation erneut ausführen)
pt não instalado (execute a instalação novamente)
pl niezainstalowany (uruchom ponownie instalator)
ru не установлен (запустите установку заново)
zh 未安装（请重新运行安装程序）
ja 未インストール（インストーラーを再実行してください）
@@ arriva con il prossimo aggiornamento
en arrives with the next update
es llega con la próxima actualización
fr arrivera avec la prochaine mise à jour
de kommt mit dem nächsten Update
pt chega com a próxima atualização
pl pojawi się przy następnej aktualizacji
ru появится со следующим обновлением
zh 将随下次更新提供
ja 次回の更新で追加されます
@@ non trovato (rilancia l'installazione)
en not found (run the installer again)
es no encontrado (vuelve a ejecutar la instalación)
fr introuvable (relancez l'installation)
de nicht gefunden (Installation erneut ausführen)
pt não encontrado (execute a instalação novamente)
pl nie znaleziono (uruchom ponownie instalator)
ru не найден (запустите установку заново)
zh 未找到（请重新运行安装程序）
ja 見つかりません（インストーラーを再実行してください）
@@ Motore antivirus: {0}
en Antivirus engine: {0}
es Motor antivirus: {0}
fr Moteur antivirus : {0}
de Antivirus-Engine: {0}
pt Motor antivírus: {0}
pl Silnik antywirusowy: {0}
ru Антивирусный движок: {0}
zh 防病毒引擎：{0}
ja ウイルス対策エンジン: {0}
@@ Secondo motore: {0}
en Second engine: {0}
es Segundo motor: {0}
fr Second moteur : {0}
de Zweite Engine: {0}
pt Segundo motor: {0}
pl Drugi silnik: {0}
ru Второй движок: {0}
zh 第二引擎：{0}
ja 第2エンジン: {0}
@@ Programma: versione {0}
en Program: version {0}
es Programa: versión {0}
fr Programme : version {0}
de Programm: Version {0}
pt Programa: versão {0}
pl Program: wersja {0}
ru Программа: версия {0}
zh 程序：版本 {0}
ja プログラム: バージョン {0}
@@  - si aggiorna da solo
en  - updates itself
es  - se actualiza solo
fr  - se met à jour tout seul
de  - aktualisiert sich selbst
pt  - atualiza-se sozinho
pl  - aktualizuje się sam
ru  - обновляется сама
zh  - 自动更新
ja  - 自動で更新されます
@@ Ultimo aggiornamento del motore: {0}
en Last engine update: {0}
es Última actualización del motor: {0}
fr Dernière mise à jour du moteur : {0}
de Letztes Engine-Update: {0}
pt Última atualização do motor: {0}
pl Ostatnia aktualizacja silnika: {0}
ru Последнее обновление движка: {0}
zh 引擎上次更新：{0}
ja エンジンの最終更新: {0}
@@ ancora attivo (l'installazione non è riuscita a toglierlo)
en still active (the installation could not remove it)
es sigue activo (la instalación no consiguió quitarlo)
fr encore actif (l'installation n'a pas réussi à le retirer)
de noch aktiv (die Installation konnte es nicht entfernen)
pt ainda ativo (a instalação não conseguiu removê-lo)
pl nadal aktywny (instalator nie zdołał go usunąć)
ru всё ещё активно (установщику не удалось убрать)
zh 仍处于启用状态（安装程序未能移除）
ja まだ有効です（インストーラーが削除できませんでした）
@@ Aggiornamento automatico in corso...
en Automatic update in progress...
es Actualización automática en curso...
fr Mise à jour automatique en cours...
de Automatisches Update läuft...
pt Atualização automática em andamento...
pl Trwa automatyczna aktualizacja...
ru Идёт автоматическое обновление...
zh 正在自动更新...
ja 自動更新中...
@@ La protezione resta attiva. Per chiudere: tasto destro sull'icona, Esci.
en Protection stays on. To close: right-click the icon, Exit.
es La protección sigue activa. Para cerrar: botón derecho sobre el icono, Salir.
fr La protection reste active. Pour fermer : clic droit sur l'icône, Quitter.
de Der Schutz bleibt aktiv. Zum Beenden: Rechtsklick auf das Symbol, Beenden.
pt A proteção continua ativa. Para fechar: botão direito no ícone, Sair.
pl Ochrona pozostaje włączona. Aby zamknąć: prawy przycisk na ikonie, Zakończ.
ru Защита остаётся включённой. Чтобы закрыть: правой кнопкой по значку, «Выход».
zh 保护保持开启。要关闭：右键单击图标，选择“退出”。
ja 保護は有効のままです。終了するには、アイコンを右クリックして「終了」を選びます。
@@ C'e' gia' un'operazione in corso.
en An operation is already in progress.
es Ya hay una operación en curso.
fr Une opération est déjà en cours.
de Es läuft bereits ein Vorgang.
pt Já há uma operação em andamento.
pl Trwa już inna operacja.
ru Уже выполняется другая операция.
zh 已有操作正在进行。
ja 別の処理が実行中です。
@@ Occupato
en Busy
es Ocupado
fr Occupé
de Beschäftigt
pt Ocupado
pl Zajęty
ru Занято
zh 忙碌中
ja 処理中
@@ Errore: {0}
en Error: {0}
es Error: {0}
fr Erreur : {0}
de Fehler: {0}
pt Erro: {0}
pl Błąd: {0}
ru Ошибка: {0}
zh 错误：{0}
ja エラー: {0}
@@ Motore antivirus non trovato: rilancia l'installazione.
en Antivirus engine not found: run the installer again.
es Motor antivirus no encontrado: vuelve a ejecutar la instalación.
fr Moteur antivirus introuvable : relancez l'installation.
de Antivirus-Engine nicht gefunden: Installation erneut ausführen.
pt Motor antivírus não encontrado: execute a instalação novamente.
pl Nie znaleziono silnika antywirusowego: uruchom ponownie instalator.
ru Антивирусный движок не найден: запустите установку заново.
zh 未找到防病毒引擎：请重新运行安装程序。
ja ウイルス対策エンジンが見つかりません。インストーラーを再実行してください。
@@ Impossibile avviare l'aggiornamento del motore.
en Could not start the engine update.
es No se puede iniciar la actualización del motor.
fr Impossible de démarrer la mise à jour du moteur.
de Das Engine-Update konnte nicht gestartet werden.
pt Não foi possível iniciar a atualização do motor.
pl Nie można uruchomić aktualizacji silnika.
ru Не удалось запустить обновление движка.
zh 无法启动引擎更新。
ja エンジンの更新を開始できませんでした。
@@ Aggiornamento interrotto.
en Update interrupted.
es Actualización interrumpida.
fr Mise à jour interrompue.
de Update abgebrochen.
pt Atualização interrompida.
pl Aktualizacja przerwana.
ru Обновление прервано.
zh 更新已中断。
ja 更新が中断されました。
@@ Aggiornamento del motore non riuscito: controlla la connessione a internet. Se continua, rilancia l'installazione.
en The engine update failed: check your internet connection. If it keeps happening, run the installer again.
es La actualización del motor ha fallado: comprueba la conexión a internet. Si continúa, vuelve a ejecutar la instalación.
fr La mise à jour du moteur a échoué : vérifiez la connexion internet. Si cela continue, relancez l'installation.
de Das Engine-Update ist fehlgeschlagen: Prüfe die Internetverbindung. Wenn es weiter passiert, führe die Installation erneut aus.
pt A atualização do motor falhou: verifique a conexão com a internet. Se continuar, execute a instalação novamente.
pl Aktualizacja silnika nie powiodła się: sprawdź połączenie z internetem. Jeśli się powtarza, uruchom ponownie instalator.
ru Не удалось обновить движок: проверьте подключение к интернету. Если повторится, запустите установку заново.
zh 引擎更新失败：请检查网络连接。若持续出现，请重新运行安装程序。
ja エンジンの更新に失敗しました。インターネット接続を確認してください。続く場合はインストーラーを再実行してください。
@@ Parte {0} scaricata.
en Part {0} downloaded.
es Parte {0} descargada.
fr Partie {0} téléchargée.
de Teil {0} heruntergeladen.
pt Parte {0} baixada.
pl Pobrano część {0}.
ru Часть {0} загружена.
zh 部分 {0} 已下载。
ja パート {0} をダウンロードしました。
@@ Firme del motore NON aggiornate: il server ha messo in pausa i download fino alle {0}. 
en Engine signatures NOT updated: the server has paused downloads until {0}. 
es Firmas del motor NO actualizadas: el servidor ha pausado las descargas hasta las {0}. 
fr Signatures du moteur NON mises à jour : le serveur a suspendu les téléchargements jusqu'à {0}. 
de Engine-Signaturen NICHT aktualisiert: Der Server pausiert die Downloads bis {0}. 
pt Assinaturas do motor NÃO atualizadas: o servidor pausou os downloads até {0}. 
pl Sygnatury silnika NIE zaktualizowane: serwer wstrzymał pobieranie do {0}. 
ru Сигнатуры движка НЕ обновлены: сервер приостановил загрузки до {0}. 
zh 引擎特征未更新：服务器暂停下载直到 {0}。 
ja エンジン定義は更新されていません: サーバーが {0} までダウンロードを停止しています。 
@@ {0} su {1}
en {0} of {1}
es {0} de {1}
fr {0} sur {1}
de {0} von {1}
pt {0} de {1}
pl {0} z {1}
ru {0} из {1}
zh {0}/{1}
ja {0}/{1}
@@ {0}{1} MB scaricati ({2} MB/s)
en {0}{1} MB downloaded ({2} MB/s)
es {0}{1} MB descargados ({2} MB/s)
fr {0}{1} Mo téléchargés ({2} Mo/s)
de {0}{1} MB geladen ({2} MB/s)
pt {0}{1} MB baixados ({2} MB/s)
pl {0}{1} MB pobrano ({2} MB/s)
ru {0}{1} МБ загружено ({2} МБ/с)
zh {0}{1} MB 已下载（{2} MB/s）
ja {0}{1} MB ダウンロード済み（{2} MB/s）
@@  (errore {0})
en  (error {0})
es  (error {0})
fr  (erreur {0})
de  (Fehler {0})
pt  (erro {0})
pl  (błąd {0})
ru  (ошибка {0})
zh  （错误 {0}）
ja  （エラー {0}）
@@ Secondo motore non installato: rilancia l'installazione per aggiungerlo.
en Second engine not installed: run the installer again to add it.
es Segundo motor no instalado: vuelve a ejecutar la instalación para añadirlo.
fr Second moteur non installé : relancez l'installation pour l'ajouter.
de Zweite Engine nicht installiert: Führe die Installation erneut aus, um sie hinzuzufügen.
pt Segundo motor não instalado: execute a instalação novamente para adicioná-lo.
pl Drugi silnik nie jest zainstalowany: uruchom ponownie instalator, aby go dodać.
ru Второй движок не установлен: запустите установку заново, чтобы добавить его.
zh 未安装第二引擎：请重新运行安装程序以添加。
ja 第2エンジンがインストールされていません。インストーラーを再実行して追加してください。
@@ la rete non risponde, riprovo...
en the network is not responding, retrying...
es la red no responde, reintentando...
fr le réseau ne répond pas, nouvel essai...
de das Netzwerk antwortet nicht, neuer Versuch...
pt a rede não responde, tentando de novo...
pl sieć nie odpowiada, ponawiam...
ru сеть не отвечает, пробую снова...
zh 网络无响应，正在重试...
ja ネットワークが応答しません。再試行中...
@@ preparazione (qualche secondo)...
en preparing (a few seconds)...
es preparando (unos segundos)...
fr préparation (quelques secondes)...
de Vorbereitung (ein paar Sekunden)...
pt preparando (alguns segundos)...
pl przygotowanie (kilka sekund)...
ru подготовка (несколько секунд)...
zh 准备中（几秒钟）...
ja 準備中（数秒）...
@@ {0} installate.
en {0} installed.
es {0} instaladas.
fr {0} installées.
de {0} installiert.
pt {0} instaladas.
pl zainstalowano {0}.
ru установлено {0}.
zh 已安装 {0} 条。
ja {0} 件をインストールしました。
@@ non scaricate.
en not downloaded.
es no descargadas.
fr non téléchargées.
de nicht geladen.
pt não baixadas.
pl niepobrane.
ru не загружены.
zh 未下载。
ja ダウンロードできませんでした。
@@ non scaricate
en not downloaded
es no descargadas
fr non téléchargées
de nicht geladen
pt não baixadas
pl niepobrane
ru не загружены
zh 未下载
ja ダウンロードできず
@@ Firme del motore in pausa fino alle {0}
en Engine signatures paused until {0}
es Firmas del motor en pausa hasta las {0}
fr Signatures du moteur en pause jusqu'à {0}
de Engine-Signaturen pausiert bis {0}
pt Assinaturas do motor em pausa até {0}
pl Sygnatury silnika wstrzymane do {0}
ru Сигнатуры движка приостановлены до {0}
zh 引擎特征暂停至 {0}
ja エンジン定義は {0} まで停止中
@@ NON aggiornato
en NOT updated
es NO actualizado
fr NON à jour
de NICHT aktualisiert
pt NÃO atualizado
pl NIE zaktualizowany
ru НЕ обновлён
zh 未更新
ja 未更新
@@ Aggiornamento finito, ma non tutto è stato scaricato: guarda il riquadro qui sotto.
en Update finished, but not everything was downloaded: see the box below.
es Actualización terminada, pero no se ha descargado todo: mira el recuadro de abajo.
fr Mise à jour terminée, mais tout n'a pas été téléchargé : voyez l'encadré ci-dessous.
de Update beendet, aber nicht alles wurde geladen: siehe das Feld unten.
pt Atualização terminada, mas nem tudo foi baixado: veja o quadro abaixo.
pl Aktualizacja zakończona, ale nie wszystko pobrano: zobacz pole poniżej.
ru Обновление закончено, но загружено не всё: смотрите поле ниже.
zh 更新结束，但并非全部下载成功：请查看下方方框。
ja 更新は終了しましたが、一部をダウンロードできませんでした。下の欄を確認してください。
@@ Aggiornamento completato.
en Update complete.
es Actualización completada.
fr Mise à jour terminée.
de Update abgeschlossen.
pt Atualização concluída.
pl Aktualizacja zakończona.
ru Обновление завершено.
zh 更新完成。
ja 更新が完了しました。
@@ Errore
en Error
es Error
fr Erreur
de Fehler
pt Erro
pl Błąd
ru Ошибка
zh 错误
ja エラー
@@ Percorso non valido.
en Invalid path.
es Ruta no válida.
fr Chemin non valide.
de Ungültiger Pfad.
pt Caminho inválido.
pl Nieprawidłowa ścieżka.
ru Неверный путь.
zh 路径无效。
ja 無効なパスです。
@@ C'e' gia' un'operazione in corso. Attendi che finisca oppure fermala (Ferma nella scheda Scansione, Annulla nella scheda Aggiornamenti).
en An operation is already in progress. Wait for it to finish or stop it (Stop in the Scan tab, Cancel in the Updates tab).
es Ya hay una operación en curso. Espera a que termine o detenla (Detener en la pestaña Análisis, Cancelar en la pestaña Actualizaciones).
fr Une opération est déjà en cours. Attendez qu'elle se termine ou arrêtez-la (Arrêter dans l'onglet Analyse, Annuler dans l'onglet Mises à jour).
de Es läuft bereits ein Vorgang. Warte, bis er fertig ist, oder stoppe ihn (Stoppen im Reiter Scan, Abbrechen im Reiter Updates).
pt Já há uma operação em andamento. Espere terminar ou pare-a (Parar na aba Verificação, Cancelar na aba Atualizações).
pl Trwa już inna operacja. Poczekaj na jej koniec lub ją zatrzymaj (Zatrzymaj w karcie Skanowanie, Anuluj w karcie Aktualizacje).
ru Уже выполняется другая операция. Дождитесь окончания или остановите её («Остановить» на вкладке «Проверка», «Отмена» на вкладке «Обновления»).
zh 已有操作正在进行。请等待完成或将其停止（“扫描”页的“停止”，“更新”页的“取消”）。
ja 別の処理が実行中です。終了を待つか停止してください（「スキャン」タブの「停止」、「更新」タブの「キャンセル」）。
@@ Avvio...
en Starting...
es Iniciando...
fr Démarrage...
de Start...
pt Iniciando...
pl Uruchamianie...
ru Запуск...
zh 正在启动...
ja 開始しています...
@@ Rapida
en Quick
es Rápido
fr Rapide
de Schnell
pt Rápida
pl Szybkie
ru Быстрая
zh 快速
ja クイック
@@ Settimanale
en Weekly
es Semanal
fr Hebdomadaire
de Wöchentlich
pt Semanal
pl Tygodniowe
ru Еженедельная
zh 每周
ja 週次
@@ Interruzione richiesta...
en Stop requested...
es Detención solicitada...
fr Arrêt demandé...
de Abbruch angefordert...
pt Parada solicitada...
pl Zażądano zatrzymania...
ru Запрошена остановка...
zh 已请求停止...
ja 停止を要求しました...
@@ Arresto in corso...
en Stopping...
es Deteniendo...
fr Arrêt en cours...
de Wird gestoppt...
pt Parando...
pl Zatrzymywanie...
ru Остановка...
zh 正在停止...
ja 停止中...
@@ Arresto della scansione...
en Stopping the scan...
es Deteniendo el análisis...
fr Arrêt de l'analyse...
de Scan wird gestoppt...
pt Parando a verificação...
pl Zatrzymywanie skanowania...
ru Останавливаю проверку...
zh 正在停止扫描...
ja スキャンを停止しています...
@@    chiuso il programma in esecuzione da questo file
en    closed the program running from this file
es    cerrado el programa que se ejecutaba desde este archivo
fr    programme lancé depuis ce fichier fermé
de    das aus dieser Datei laufende Programm beendet
pt    programa em execução a partir deste arquivo encerrado
pl    zamknięto program uruchomiony z tego pliku
ru    закрыта программа, запущенная из этого файла
zh    已结束从该文件运行的程序
ja    このファイルから実行中のプログラムを終了しました
@@    tolto dall'avvio automatico: {0}
en    removed from automatic startup: {0}
es    quitado del inicio automático: {0}
fr    retiré du démarrage automatique : {0}
de    aus dem Autostart entfernt: {0}
pt    removido da inicialização automática: {0}
pl    usunięto z autostartu: {0}
ru    убран из автозапуска: {0}
zh    已从开机启动中移除：{0}
ja    自動起動から削除しました: {0}
@@    motivo: il file non c'e' piu' (probabilmente l'ha gia' rimosso la protezione di Windows)
en    reason: the file is gone (Windows protection has probably already removed it)
es    motivo: el archivo ya no existe (probablemente la protección de Windows ya lo ha eliminado)
fr    motif : le fichier n'existe plus (la protection Windows l'a sans doute déjà supprimé)
de    Grund: Die Datei ist nicht mehr da (wahrscheinlich hat sie der Windows-Schutz schon entfernt)
pt    motivo: o arquivo não existe mais (provavelmente a proteção do Windows já o removeu)
pl    powód: pliku już nie ma (prawdopodobnie usunęła go ochrona Windows)
ru    причина: файла больше нет (вероятно, защита Windows уже удалила его)
zh    原因：文件已不存在（很可能已被 Windows 保护删除）
ja    理由: ファイルがありません（おそらく Windows の保護が削除済みです）
@@ File gia' sparito (rimosso dal sistema?)
en File already gone (removed by the system?)
es El archivo ya no está (¿eliminado por el sistema?)
fr Fichier déjà disparu (supprimé par le système ?)
de Datei bereits verschwunden (vom System entfernt?)
pt Arquivo já sumiu (removido pelo sistema?)
pl Plik już zniknął (usunięty przez system?)
ru Файл уже исчез (удалён системой?)
zh 文件已消失（被系统删除？）
ja ファイルは既にありません（システムが削除？）
@@ Non spostato (errore)
en Not moved (error)
es No movido (error)
fr Non déplacé (erreur)
de Nicht verschoben (Fehler)
pt Não movido (erro)
pl Nie przeniesiono (błąd)
ru Не перемещён (ошибка)
zh 未移动（错误）
ja 移動できず（エラー）
@@    motivo: {0}
en    reason: {0}
es    motivo: {0}
fr    motif : {0}
de    Grund: {0}
pt    motivo: {0}
pl    powód: {0}
ru    причина: {0}
zh    原因：{0}
ja    理由: {0}
@@ File in uso: riprovo a fine scansione
en File in use: retrying at the end of the scan
es Archivo en uso: reintento al final del análisis
fr Fichier utilisé : nouvel essai à la fin de l'analyse
de Datei in Verwendung: neuer Versuch am Scan-Ende
pt Arquivo em uso: tento de novo no fim da verificação
pl Plik w użyciu: spróbuję po skanowaniu
ru Файл занят: повторю в конце проверки
zh 文件正在使用：扫描结束时重试
ja ファイル使用中: スキャン終了時に再試行
@@ In uso: riprovo al prossimo avvio
en In use: retrying at next startup
es En uso: reintento en el próximo arranque
fr Utilisé : nouvel essai au prochain démarrage
de In Verwendung: neuer Versuch beim nächsten Start
pt Em uso: tento de novo na próxima inicialização
pl W użyciu: spróbuję przy następnym uruchomieniu
ru Занят: повторю при следующем запуске
zh 正在使用：下次启动时重试
ja 使用中: 次の起動時に再試行
@@ In quarantena (secondo tentativo): {0}
en Quarantined (second attempt): {0}
es En cuarentena (segundo intento): {0}
fr En quarantaine (second essai) : {0}
de In Quarantäne (zweiter Versuch): {0}
pt Em quarentena (segunda tentativa): {0}
pl W kwarantannie (druga próba): {0}
ru В карантине (вторая попытка): {0}
zh 已隔离（第二次尝试）：{0}
ja 隔離しました（2回目の試行）: {0}
@@ Ancora non spostato: {0}  [{1}]
en Still not moved: {0}  [{1}]
es Aún sin mover: {0}  [{1}]
fr Toujours pas déplacé : {0}  [{1}]
de Noch nicht verschoben: {0}  [{1}]
pt Ainda não movido: {0}  [{1}]
pl Nadal nie przeniesiono: {0}  [{1}]
ru Всё ещё не перемещён: {0}  [{1}]
zh 仍未移动：{0}  [{1}]
ja まだ移動できません: {0}  [{1}]
@@ solo un'anomalia del file
en just a file anomaly
es solo una anomalía del archivo
fr simple anomalie du fichier
de nur eine Dateianomalie
pt apenas uma anomalia do arquivo
pl tylko anomalia pliku
ru только аномалия файла
zh 仅为文件异常
ja ファイルの異常のみ
@@ Controllo nomi
en Name check
es Control de nombres
fr Contrôle des noms
de Namensprüfung
pt Verificação de nomes
pl Kontrola nazw
ru Проверка имён
zh 名称检查
ja 名前の検査
@@ nome ingannevole
en deceptive name
es nombre engañoso
fr nom trompeur
de irreführender Name
pt nome enganoso
pl zwodnicza nazwa
ru обманчивое имя
zh 欺骗性名称
ja 紛らわしい名前
@@ file di Windows
en Windows file
es archivo de Windows
fr fichier Windows
de Windows-Datei
pt arquivo do Windows
pl plik Windows
ru файл Windows
zh Windows 文件
ja Windows のファイル
@@ categoria 'indesiderato' su un programma gia' installato
en 'unwanted' category on an already installed program
es categoría 'no deseado' en un programa ya instalado
fr catégorie 'indésirable' sur un programme déjà installé
de Kategorie 'unerwünscht' bei installiertem Programm
pt categoria 'indesejado' num programa já instalado
pl kategoria „niechciane” w już zainstalowanym programie
ru категория «нежелательное» у уже установленной программы
zh 已安装程序上的“不需要”类别
ja インストール済みプログラムの「望ましくない」分類
@@ Analisi firme
en Signature analysis
es Análisis de firmas
fr Analyse des signatures
de Signaturanalyse
pt Análise de assinaturas
pl Analiza sygnatur
ru Анализ сигнатур
zh 特征分析
ja 定義の解析
@@ non leggibile
en not readable
es no legible
fr illisible
de nicht lesbar
pt ilegível
pl nieczytelny
ru нечитаемый
zh 无法读取
ja 読み取り不可
@@ non sono riuscito a controllare la firma
en I could not check the signature
es no he podido comprobar la firma
fr je n'ai pas pu vérifier la signature
de Signatur konnte nicht geprüft werden
pt não consegui verificar a assinatura
pl nie udało się sprawdzić podpisu
ru не удалось проверить подпись
zh 无法检查签名
ja 署名を確認できませんでした
@@ firmato da Microsoft
en signed by Microsoft
es firmado por Microsoft
fr signé par Microsoft
de von Microsoft signiert
pt assinado pela Microsoft
pl podpisany przez Microsoft
ru подписан Microsoft
zh 由 Microsoft 签名
ja Microsoft の署名あり
@@ firmato digitalmente
en digitally signed
es firmado digitalmente
fr signé numériquement
de digital signiert
pt assinado digitalmente
pl podpisany cyfrowo
ru подписан цифровой подписью
zh 带数字签名
ja デジタル署名あり
@@ file noto e legittimo
en known legitimate file
es archivo conocido y legítimo
fr fichier connu et légitime
de bekannte, harmlose Datei
pt arquivo conhecido e legítimo
pl znany, bezpieczny plik
ru известный легитимный файл
zh 已知的合法文件
ja 既知の正規ファイル
@@ programma potenzialmente indesiderato
en potentially unwanted program
es programa potencialmente no deseado
fr programme potentiellement indésirable
de potenziell unerwünschtes Programm
pt programa potencialmente indesejado
pl program potencjalnie niechciany
ru потенциально нежелательная программа
zh 潜在不需要的程序
ja 望ましくない可能性のあるプログラム
@@ secondo motore su un programma installato
en second engine on an installed program
es segundo motor en un programa instalado
fr second moteur sur un programme installé
de zweite Engine bei installiertem Programm
pt segundo motor num programa instalado
pl drugi silnik w zainstalowanym programie
ru второй движок на установленной программе
zh 已安装程序上的第二引擎检测
ja インストール済みプログラムへの第2エンジンの検出
@@ firma non ufficiale su un programma installato
en unofficial signature on an installed program
es firma no oficial en un programa instalado
fr signature non officielle sur un programme installé
de inoffizielle Signatur bei installiertem Programm
pt assinatura não oficial num programa instalado
pl nieoficjalna sygnatura w zainstalowanym programie
ru неофициальная сигнатура на установленной программе
zh 已安装程序上的非官方特征
ja インストール済みプログラムへの非公式定義の検出
@@ Messo in quarantena (era bloccato): {0}
en Quarantined (it was locked): {0}
es Puesto en cuarentena (estaba bloqueado): {0}
fr Mis en quarantaine (il était verrouillé) : {0}
de In Quarantäne verschoben (war gesperrt): {0}
pt Colocado em quarentena (estava bloqueado): {0}
pl Przeniesiono do kwarantanny (był zablokowany): {0}
ru Помещён в карантин (был заблокирован): {0}
zh 已移入隔离区（此前被锁定）：{0}
ja 隔離しました（ロックされていました）: {0}
@@ Rilevato
en Detected
es Detectado
fr Détecté
de Erkannt
pt Detectado
pl Wykryto
ru Обнаружено
zh 已检测
ja 検出
@@ Non isolato: {0}
en Not isolated: {0}
es No aislado: {0}
fr Non isolé : {0}
de Nicht isoliert: {0}
pt Não isolado: {0}
pl Nie odizolowano: {0}
ru Не изолирован: {0}
zh 未隔离：{0}
ja 隔離せず: {0}
@@ !!! TROVATO [{0}] {1}  ->  {2}  [{3}]
en !!! FOUND [{0}] {1}  ->  {2}  [{3}]
es !!! ENCONTRADO [{0}] {1}  ->  {2}  [{3}]
fr !!! TROUVÉ [{0}] {1}  ->  {2}  [{3}]
de !!! GEFUNDEN [{0}] {1}  ->  {2}  [{3}]
pt !!! ENCONTRADO [{0}] {1}  ->  {2}  [{3}]
pl !!! ZNALEZIONO [{0}] {1}  ->  {2}  [{3}]
ru !!! НАЙДЕНО [{0}] {1}  ->  {2}  [{3}]
zh !!! 发现 [{0}] {1}  ->  {2}  [{3}]
ja !!! 検出 [{0}] {1}  ->  {2}  [{3}]
@@ IN QUARANTENA
en QUARANTINED
es EN CUARENTENA
fr EN QUARANTAINE
de IN QUARANTÄNE
pt EM QUARENTENA
pl W KWARANTANNIE
ru В КАРАНТИНЕ
zh 已隔离
ja 隔離済み
@@ Scansione rapida: preparo le zone a rischio...
en Quick scan: preparing the at-risk areas...
es Análisis rápido: preparando las zonas de riesgo...
fr Analyse rapide : préparation des zones à risque...
de Schnellscan: Risikobereiche werden vorbereitet...
pt Verificação rápida: preparando as áreas de risco...
pl Szybkie skanowanie: przygotowuję zagrożone miejsca...
ru Быстрая проверка: готовлю уязвимые места...
zh 快速扫描：正在准备高风险区域...
ja クイックスキャン: 危険な場所を準備しています...
@@ Nessuna posizione da controllare.
en No location to check.
es No hay ninguna ubicación que revisar.
fr Aucun emplacement à vérifier.
de Kein Ort zu prüfen.
pt Nenhum local para verificar.
pl Brak miejsc do sprawdzenia.
ru Нет мест для проверки.
zh 没有需要检查的位置。
ja 検査する場所がありません。
@@ Avvio del motore (la prima volta puo' richiedere un minuto)...
en Starting the engine (the first time it can take a minute)...
es Arrancando el motor (la primera vez puede tardar un minuto)...
fr Démarrage du moteur (la première fois, cela peut prendre une minute)...
de Engine wird gestartet (beim ersten Mal kann das eine Minute dauern)...
pt Iniciando o motor (na primeira vez pode levar um minuto)...
pl Uruchamianie silnika (za pierwszym razem może to potrwać minutę)...
ru Запуск движка (в первый раз это может занять минуту)...
zh 正在启动引擎（首次可能需要一分钟）...
ja エンジンを起動しています（初回は1分ほどかかることがあります）...
@@ Bloccato da Windows
en Blocked by Windows
es Bloqueado por Windows
fr Bloqué par Windows
de Von Windows blockiert
pt Bloqueado pelo Windows
pl Zablokowany przez Windows
ru Заблокирован Windows
zh 被 Windows 拦截
ja Windows がブロック
@@ Windows ci ha trovato un virus
en Windows found a virus in it
es Windows ha encontrado un virus en él
fr Windows y a trouvé un virus
de Windows hat darin einen Virus gefunden
pt O Windows encontrou um vírus nele
pl Windows znalazł w nim wirusa
ru Windows нашла в нём вирус
zh Windows 在其中发现了病毒
ja Windows がウイルスを検出しました
@@ Attenzione: motore antivirus non trovato, controllo solo gli elenchi.
en Warning: antivirus engine not found, checking the lists only.
es Atención: motor antivirus no encontrado, reviso solo las listas.
fr Attention : moteur antivirus introuvable, je ne vérifie que les listes.
de Achtung: Antivirus-Engine nicht gefunden, ich prüfe nur die Listen.
pt Atenção: motor antivírus não encontrado, verifico só as listas.
pl Uwaga: nie znaleziono silnika, sprawdzam tylko listy.
ru Внимание: движок не найден, проверяю только по спискам.
zh 注意：未找到防病毒引擎，仅检查列表。
ja 注意: ウイルス対策エンジンが見つからないため、リストだけで検査します。
@@ Attenzione: elenchi mancanti: usa la scheda Aggiornamenti.
en Warning: lists missing: use the Updates tab.
es Atención: faltan las listas: usa la pestaña Actualizaciones.
fr Attention : listes manquantes : utilisez l'onglet Mises à jour.
de Achtung: Listen fehlen: Nutze den Reiter Updates.
pt Atenção: faltam as listas: use a aba Atualizações.
pl Uwaga: brak list: użyj karty Aktualizacje.
ru Внимание: нет списков: откройте вкладку «Обновления».
zh 注意：缺少列表：请使用“更新”标签页。
ja 注意: リストがありません。「更新」タブを使ってください。
@@ Controllato: {0}
en Checked: {0}
es Revisado: {0}
fr Vérifié : {0}
de Geprüft: {0}
pt Verificado: {0}
pl Sprawdzono: {0}
ru Проверено: {0}
zh 已检查：{0}
ja 検査済み: {0}
@@ Impossibile verificare: {0}
en Could not verify: {0}
es No se ha podido comprobar: {0}
fr Impossible de vérifier : {0}
de Prüfung nicht möglich: {0}
pt Não foi possível verificar: {0}
pl Nie można sprawdzić: {0}
ru Не удалось проверить: {0}
zh 无法验证：{0}
ja 確認できません: {0}
@@ Errore del motore antivirus.
en Antivirus engine error.
es Error del motor antivirus.
fr Erreur du moteur antivirus.
de Fehler der Antivirus-Engine.
pt Erro do motor antivírus.
pl Błąd silnika antywirusowego.
ru Ошибка антивирусного движка.
zh 防病毒引擎错误。
ja ウイルス対策エンジンのエラーです。
@@ {0} file controllati (sto ancora contando)  -  {1}
en {0} files checked (still counting)  -  {1}
es {0} archivos revisados (todavía contando)  -  {1}
fr {0} fichiers vérifiés (comptage en cours)  -  {1}
de {0} Dateien geprüft (zähle noch)  -  {1}
pt {0} arquivos verificados (ainda contando)  -  {1}
pl Sprawdzone pliki: {0} (wciąż liczę)  -  {1}
ru Проверено файлов: {0} (ещё считаю)  -  {1}
zh 已检查 {0} 个文件（仍在计数）  -  {1}
ja {0} ファイルを検査（まだ数えています）  -  {1}
@@ {0} / {1} file  -  tempo rimasto circa {2}  -  {3}
en {0} / {1} files  -  about {2} left  -  {3}
es {0} / {1} archivos  -  tiempo restante aprox. {2}  -  {3}
fr {0} / {1} fichiers  -  reste environ {2}  -  {3}
de {0} / {1} Dateien  -  noch etwa {2}  -  {3}
pt {0} / {1} arquivos  -  tempo restante cerca de {2}  -  {3}
pl {0} / {1} plików  -  pozostało około {2}  -  {3}
ru {0} / {1} файлов  -  осталось примерно {2}  -  {3}
zh {0} / {1} 个文件  -  预计剩余 {2}  -  {3}
ja {0} / {1} ファイル  -  残り約 {2}  -  {3}
@@ File controllati. Verifico le segnalazioni...
en Files checked. Verifying the detections...
es Archivos revisados. Verificando las detecciones...
fr Fichiers vérifiés. Vérification des détections...
de Dateien geprüft. Treffer werden überprüft...
pt Arquivos verificados. Conferindo as detecções...
pl Pliki sprawdzone. Weryfikuję wykrycia...
ru Файлы проверены. Перепроверяю обнаружения...
zh 文件已检查。正在核实检测结果...
ja ファイルを検査しました。検出内容を確認しています...
@@ Segnalazioni trovate prima di fermare: {0}. Le controllo in sottofondo e ti avviso se serve.
en Detections found before stopping: {0}. I will check them in the background and warn you if needed.
es Detecciones encontradas antes de detener: {0}. Las reviso en segundo plano y te aviso si hace falta.
fr Détections trouvées avant l'arrêt : {0}. Je les vérifie en arrière-plan et je vous préviens si nécessaire.
de Vor dem Stoppen gefundene Treffer: {0}. Ich prüfe sie im Hintergrund und warne dich bei Bedarf.
pt Detecções encontradas antes de parar: {0}. Vou conferi-las em segundo plano e aviso se for preciso.
pl Wykrycia przed zatrzymaniem: {0}. Sprawdzę je w tle i w razie potrzeby dam znać.
ru Обнаружений до остановки: {0}. Проверю их в фоне и предупрежу, если нужно.
zh 停止前发现的检测结果：{0}。我会在后台检查，需要时提醒你。
ja 停止前に見つかった検出: {0}。バックグラウンドで確認し、必要なら知らせます。
@@ Scansione completata in {0}.
en Scan completed in {0}.
es Análisis completado en {0}.
fr Analyse terminée en {0}.
de Scan in {0} abgeschlossen.
pt Verificação concluída em {0}.
pl Skanowanie zakończone w {0}.
ru Проверка завершена за {0}.
zh 扫描完成，用时 {0}。
ja スキャンは {0} で完了しました。
@@ --- File controllati: {0} (di cui {1} gia' verificati perche' invariati o identici) ---
en --- Files checked: {0} ({1} of them already verified because unchanged or identical) ---
es --- Archivos revisados: {0} ({1} ya verificados por no haber cambiado o ser idénticos) ---
fr --- Fichiers vérifiés : {0} (dont {1} déjà vérifiés car inchangés ou identiques) ---
de --- Geprüfte Dateien: {0} (davon {1} bereits geprüft, weil unverändert oder identisch) ---
pt --- Arquivos verificados: {0} ({1} já conferidos por estarem inalterados ou idênticos) ---
pl --- Sprawdzone pliki: {0} (w tym {1} już zweryfikowanych, bo niezmienione lub identyczne) ---
ru --- Проверено файлов: {0} (из них {1} уже проверены ранее: не изменились или идентичны) ---
zh --- 已检查文件：{0}（其中 {1} 个因未变化或相同而此前已验证） ---
ja --- 検査ファイル数: {0}（うち {1} 件は変更なし・同一のため確認済み） ---
@@ Tempi: avvio motore {0}; analisi {1}. Somma di tutti i lavori paralleli: motore {2}, secondo motore {3}, firme {4}, impronte {5}, archivi {6}.
en Times: engine start {0}; analysis {1}. Total of all parallel work: engine {2}, second engine {3}, signatures {4}, fingerprints {5}, archives {6}.
es Tiempos: arranque del motor {0}; análisis {1}. Suma de todos los trabajos en paralelo: motor {2}, segundo motor {3}, firmas {4}, huellas {5}, comprimidos {6}.
fr Durées : démarrage du moteur {0} ; analyse {1}. Total des travaux en parallèle : moteur {2}, second moteur {3}, signatures {4}, empreintes {5}, archives {6}.
de Zeiten: Engine-Start {0}; Analyse {1}. Summe aller parallelen Arbeiten: Engine {2}, zweite Engine {3}, Signaturen {4}, Fingerabdrücke {5}, Archive {6}.
pt Tempos: início do motor {0}; análise {1}. Soma de todos os trabalhos paralelos: motor {2}, segundo motor {3}, assinaturas {4}, impressões {5}, compactados {6}.
pl Czasy: start silnika {0}; analiza {1}. Suma wszystkich prac równoległych: silnik {2}, drugi silnik {3}, sygnatury {4}, odciski {5}, archiwa {6}.
ru Время: запуск движка {0}; анализ {1}. Сумма параллельных работ: движок {2}, второй движок {3}, подписи {4}, отпечатки {5}, архивы {6}.
zh 用时：引擎启动 {0}；分析 {1}。所有并行工作合计：引擎 {2}，第二引擎 {3}，特征 {4}，指纹 {5}，压缩包 {6}。
ja 時間: エンジン起動 {0}、解析 {1}。並行処理の合計: エンジン {2}、第2エンジン {3}、定義 {4}、指紋 {5}、圧縮ファイル {6}。
@@ File di Windows e Microsoft riconosciuti dalla firma, senza passare dai motori: {0}.
en Windows and Microsoft files recognised by their signature, without going through the engines: {0}.
es Archivos de Windows y Microsoft reconocidos por su firma, sin pasar por los motores: {0}.
fr Fichiers Windows et Microsoft reconnus à leur signature, sans passer par les moteurs : {0}.
de An der Signatur erkannte Windows- und Microsoft-Dateien, ohne Engine-Prüfung: {0}.
pt Arquivos do Windows e da Microsoft reconhecidos pela assinatura, sem passar pelos motores: {0}.
pl Pliki Windows i Microsoft rozpoznane po podpisie, bez silników: {0}.
ru Файлы Windows и Microsoft, распознанные по подписи без движков: {0}.
zh 凭签名识别、未经引擎的 Windows 和 Microsoft 文件：{0}。
ja 署名で判定し、エンジンに通さなかった Windows と Microsoft のファイル: {0}。
@@ Archivi di programmi e giochi controllati con gli elenchi (scansione rapida): {0}. La scansione completa li fa analizzare anche al motore.
en Program and game archives checked with the lists (quick scan): {0}. The full scan also has the engine analyse them.
es Comprimidos de programas y juegos revisados con las listas (análisis rápido): {0}. El análisis completo también los pasa por el motor.
fr Archives de programmes et de jeux vérifiées avec les listes (analyse rapide) : {0}. L'analyse complète les fait aussi analyser par le moteur.
de Mit den Listen geprüfte Programm- und Spielearchive (Schnellscan): {0}. Der vollständige Scan lässt sie auch von der Engine analysieren.
pt Compactados de programas e jogos verificados com as listas (verificação rápida): {0}. A verificação completa também os passa pelo motor.
pl Archiwa programów i gier sprawdzone listami (szybkie skanowanie): {0}. Pełne skanowanie analizuje je także silnikiem.
ru Архивы программ и игр, проверенные по спискам (быстрая проверка): {0}. Полная проверка отдаёт их и движку.
zh 用列表检查的程序和游戏压缩包（快速扫描）：{0}。全盘扫描还会让引擎分析它们。
ja リストで検査したプログラムやゲームの圧縮ファイル（クイックスキャン）: {0}。フルスキャンではエンジンでも解析します。
@@ Archivi e file grandi analizzati dal motore: {0}, in media {1} s ciascuno.
en Archives and large files analysed by the engine: {0}, {1} s each on average.
es Comprimidos y archivos grandes analizados por el motor: {0}, {1} s de media cada uno.
fr Archives et gros fichiers analysés par le moteur : {0}, {1} s chacun en moyenne.
de Von der Engine analysierte Archive und große Dateien: {0}, im Schnitt {1} s je Datei.
pt Compactados e arquivos grandes analisados pelo motor: {0}, em média {1} s cada.
pl Archiwa i duże pliki przeanalizowane przez silnik: {0}, średnio {1} s każdy.
ru Архивы и большие файлы, проанализированные движком: {0}, в среднем {1} с на каждый.
zh 引擎分析的压缩包和大文件：{0}，平均每个 {1} 秒。
ja エンジンで解析した圧縮ファイルと大きなファイル: {0}（平均 {1} 秒）。
@@ Attenzione: {0} file troppo grandi o complessi non sono stati analizzati fino in fondo dal motore. Sono stati comunque confrontati con gli elenchi.
en Warning: {0} files that are too large or complex were not fully analysed by the engine. They were still compared with the lists.
es Atención: el motor no ha analizado hasta el final {0} archivos demasiado grandes o complejos. Aun así se han comparado con las listas.
fr Attention : {0} fichiers trop volumineux ou complexes n'ont pas été analysés entièrement par le moteur. Ils ont tout de même été comparés aux listes.
de Achtung: {0} zu große oder komplexe Dateien wurden von der Engine nicht vollständig analysiert. Sie wurden trotzdem mit den Listen verglichen.
pt Atenção: {0} arquivos grandes ou complexos demais não foram analisados até o fim pelo motor. Mesmo assim foram comparados com as listas.
pl Uwaga: silnik nie przeanalizował do końca zbyt dużych lub złożonych plików: {0}. Mimo to porównano je z listami.
ru Внимание: слишком больших или сложных файлов, не проанализированных движком до конца: {0}. Они всё равно сверены со списками.
zh 注意：有 {0} 个过大或过于复杂的文件未被引擎完整分析。仍已与列表进行比对。
ja 注意: 大きすぎる、または複雑なファイル {0} 件はエンジンが最後まで解析できませんでした。リストとの照合は行っています。
@@    incompleto: {0}
en    incomplete: {0}
es    incompleto: {0}
fr    incomplet : {0}
de    unvollständig: {0}
pt    incompleto: {0}
pl    niepełne: {0}
ru    неполный: {0}
zh    未完成：{0}
ja    不完全: {0}
@@ File non controllati per errori: {0}
en Files not checked because of errors: {0}
es Archivos no revisados por errores: {0}
fr Fichiers non vérifiés à cause d'erreurs : {0}
de Wegen Fehlern nicht geprüfte Dateien: {0}
pt Arquivos não verificados por erros: {0}
pl Pliki niesprawdzone z powodu błędów: {0}
ru Файлы, не проверенные из-за ошибок: {0}
zh 因错误未检查的文件：{0}
ja エラーで検査できなかったファイル: {0}
@@ Windows non lascia leggere {0} file perché la sua protezione ci ha trovato un virus (li trovi in Sicurezza di Windows, Cronologia protezione):
en Windows does not let {0} files be read because its protection found a virus in them (see Windows Security, Protection history):
es Windows no deja leer {0} archivos porque su protección ha encontrado un virus en ellos (los verás en Seguridad de Windows, Historial de protección):
fr Windows empêche de lire {0} fichiers parce que sa protection y a trouvé un virus (voyez Sécurité Windows, Historique de protection) :
de Windows lässt {0} Dateien nicht lesen, weil sein Schutz darin einen Virus gefunden hat (siehe Windows-Sicherheit, Schutzverlauf):
pt O Windows não deixa ler {0} arquivos porque a proteção dele encontrou um vírus (veja em Segurança do Windows, Histórico de proteção):
pl Windows nie pozwala odczytać plików: {0}, bo jego ochrona znalazła w nich wirusa (zobacz Zabezpieczenia Windows, Historia ochrony):
ru Windows не даёт прочитать файлы ({0}), потому что её защита нашла в них вирус (см. «Безопасность Windows», журнал защиты):
zh 有 {0} 个文件 Windows 不允许读取，因为其保护功能在其中发现了病毒（见 Windows 安全中心的“保护历史记录”）：
ja Windows の保護がウイルスを検出したため読み取れないファイルが {0} 件あります（Windows セキュリティの「保護の履歴」を参照）:
@@    bloccato da Windows: {0}
en    blocked by Windows: {0}
es    bloqueado por Windows: {0}
fr    bloqué par Windows : {0}
de    von Windows blockiert: {0}
pt    bloqueado pelo Windows: {0}
pl    zablokowany przez Windows: {0}
ru    заблокирован Windows: {0}
zh    被 Windows 拦截：{0}
ja    Windows がブロック: {0}
@@ File che stanno solo nel cloud, non su questo computer: {0}. Non li scarico apposta per controllarli.
en Files that are only in the cloud, not on this computer: {0}. I do not download them just to check them.
es Archivos que están solo en la nube, no en este equipo: {0}. No los descargo solo para revisarlos.
fr Fichiers présents seulement dans le cloud, pas sur cet ordinateur : {0}. Je ne les télécharge pas exprès pour les vérifier.
de Dateien, die nur in der Cloud liegen, nicht auf diesem Computer: {0}. Ich lade sie nicht extra zum Prüfen herunter.
pt Arquivos que estão só na nuvem, não neste computador: {0}. Não os baixo só para verificá-los.
pl Pliki tylko w chmurze, nie na tym komputerze: {0}. Nie pobieram ich specjalnie do sprawdzenia.
ru Файлы только в облаке, не на этом компьютере: {0}. Я не скачиваю их специально для проверки.
zh 仅存在云端、不在本机的文件：{0}。不会专门下载它们来检查。
ja このパソコンではなくクラウドにだけあるファイル: {0}。検査のためにダウンロードはしません。
@@ File che hanno rallentato di piu':
en Files that slowed things down the most:
es Archivos que más han ralentizado:
fr Fichiers qui ont le plus ralenti l'analyse :
de Dateien, die am meisten gebremst haben:
pt Arquivos que mais atrasaram:
pl Pliki, które najbardziej spowolniły:
ru Файлы, сильнее всего замедлившие проверку:
zh 拖慢扫描最多的文件：
ja 時間がかかったファイル:
@@ File ignorati perche' gia' riconosciuti come sicuri: {0}
en Files ignored because already recognised as safe: {0}
es Archivos ignorados porque ya se reconocieron como seguros: {0}
fr Fichiers ignorés car déjà reconnus comme sûrs : {0}
de Ignorierte, weil bereits als sicher erkannte Dateien: {0}
pt Arquivos ignorados por já serem reconhecidos como seguros: {0}
pl Pliki pominięte, bo już uznane za bezpieczne: {0}
ru Пропущено файлов, уже признанных безопасными: {0}
zh 因已认定安全而忽略的文件：{0}
ja 安全と確認済みのため無視したファイル: {0}
@@ Falsi allarmi scartati (file firmati, di sistema o noti): {0}
en False alarms discarded (signed, system or known files): {0}
es Falsas alarmas descartadas (archivos firmados, del sistema o conocidos): {0}
fr Fausses alertes écartées (fichiers signés, système ou connus) : {0}
de Verworfene Fehlalarme (signierte, System- oder bekannte Dateien): {0}
pt Falsos alarmes descartados (arquivos assinados, do sistema ou conhecidos): {0}
pl Odrzucone fałszywe alarmy (pliki podpisane, systemowe lub znane): {0}
ru Отброшено ложных срабатываний (подписанные, системные или известные файлы): {0}
zh 排除的误报（已签名、系统或已知文件）：{0}
ja 除外した誤検出（署名付き・システム・既知のファイル）: {0}
@@ --- Scansione completata: {0} file segnalati, {1} messi in quarantena ---
en --- Scan completed: {0} files flagged, {1} quarantined ---
es --- Análisis completado: {0} archivos señalados, {1} puestos en cuarentena ---
fr --- Analyse terminée : {0} fichiers signalés, {1} mis en quarantaine ---
de --- Scan abgeschlossen: {0} Dateien gemeldet, {1} in Quarantäne ---
pt --- Verificação concluída: {0} arquivos sinalizados, {1} em quarentena ---
pl --- Skanowanie zakończone: zgłoszone pliki: {0}, w kwarantannie: {1} ---
ru --- Проверка завершена: отмечено файлов: {0}, в карантине: {1} ---
zh --- 扫描完成：提示 {0} 个文件，隔离 {1} 个 ---
ja --- スキャン完了: {0} 件を通知、{1} 件を隔離 ---
@@ --- Scansione completata: {0} file bloccati dalla protezione di Windows ---
en --- Scan completed: {0} files blocked by Windows protection ---
es --- Análisis completado: {0} archivos bloqueados por la protección de Windows ---
fr --- Analyse terminée : {0} fichiers bloqués par la protection Windows ---
de --- Scan abgeschlossen: {0} Dateien vom Windows-Schutz blockiert ---
pt --- Verificação concluída: {0} arquivos bloqueados pela proteção do Windows ---
pl --- Skanowanie zakończone: pliki zablokowane przez ochronę Windows: {0} ---
ru --- Проверка завершена: заблокировано защитой Windows файлов: {0} ---
zh --- 扫描完成：{0} 个文件被 Windows 保护拦截 ---
ja --- スキャン完了: {0} 件が Windows の保護でブロック ---
@@ --- Scansione completata: nessuna minaccia trovata ---
en --- Scan completed: no threats found ---
es --- Análisis completado: no se ha encontrado ninguna amenaza ---
fr --- Analyse terminée : aucune menace trouvée ---
de --- Scan abgeschlossen: keine Bedrohung gefunden ---
pt --- Verificação concluída: nenhuma ameaça encontrada ---
pl --- Skanowanie zakończone: nie znaleziono zagrożeń ---
ru --- Проверка завершена: угроз не найдено ---
zh --- 扫描完成：未发现威胁 ---
ja --- スキャン完了: 脅威は見つかりませんでした ---
@@ zone a rischio
en at-risk areas
es zonas de riesgo
fr zones à risque
de Risikobereiche
pt áreas de risco
pl zagrożone miejsca
ru уязвимые места
zh 高风险区域
ja 危険な場所
@@ {0} file segnalati, {1} in quarantena
en {0} files flagged, {1} quarantined
es {0} archivos señalados, {1} en cuarentena
fr {0} fichiers signalés, {1} en quarantaine
de {0} Dateien gemeldet, {1} in Quarantäne
pt {0} arquivos sinalizados, {1} em quarentena
pl zgłoszone: {0}, w kwarantannie: {1}
ru отмечено: {0}, в карантине: {1}
zh 提示 {0} 个文件，隔离 {1} 个
ja {0} 件を通知、{1} 件を隔離
@@ {0} file bloccati da Windows
en {0} files blocked by Windows
es {0} archivos bloqueados por Windows
fr {0} fichiers bloqués par Windows
de {0} Dateien von Windows blockiert
pt {0} arquivos bloqueados pelo Windows
pl pliki zablokowane przez Windows: {0}
ru заблокировано Windows файлов: {0}
zh {0} 个文件被 Windows 拦截
ja {0} 件が Windows によりブロック
@@ Scansione settimanale finita: {0}.
en Weekly scan finished: {0}.
es Análisis semanal terminado: {0}.
fr Analyse hebdomadaire terminée : {0}.
de Wöchentlicher Scan beendet: {0}.
pt Verificação semanal concluída: {0}.
pl Cotygodniowe skanowanie zakończone: {0}.
ru Еженедельная проверка закончена: {0}.
zh 每周扫描结束：{0}。
ja 週次スキャンが終了しました: {0}。
@@ Errore durante la scansione: {0}
en Error during the scan: {0}
es Error durante el análisis: {0}
fr Erreur pendant l'analyse : {0}
de Fehler beim Scan: {0}
pt Erro durante a verificação: {0}
pl Błąd podczas skanowania: {0}
ru Ошибка во время проверки: {0}
zh 扫描时出错：{0}
ja スキャン中のエラー: {0}
@@ Scansione interrotta.
en Scan stopped.
es Análisis detenido.
fr Analyse interrompue.
de Scan abgebrochen.
pt Verificação interrompida.
pl Skanowanie przerwane.
ru Проверка прервана.
zh 扫描已中断。
ja スキャンを中断しました。
@@ {0}: Windows lo blocca perché ci ha trovato un virus.
en {0}: Windows blocks it because it found a virus in it.
es {0}: Windows lo bloquea porque ha encontrado un virus en él.
fr {0} : Windows le bloque parce qu'il y a trouvé un virus.
de {0}: Windows blockiert sie, weil es darin einen Virus gefunden hat.
pt {0}: o Windows o bloqueia porque encontrou um vírus nele.
pl {0}: Windows blokuje go, bo znalazł w nim wirusa.
ru {0}: Windows блокирует его, потому что нашла в нём вирус.
zh {0}：Windows 在其中发现病毒，已将其拦截。
ja {0}: Windows がウイルスを検出してブロックしています。
@@ Non sono riuscito a controllare {0}.
en I could not check {0}.
es No he podido revisar {0}.
fr Je n'ai pas pu vérifier {0}.
de Ich konnte {0} nicht prüfen.
pt Não consegui verificar {0}.
pl Nie udało się sprawdzić: {0}.
ru Не удалось проверить {0}.
zh 无法检查 {0}。
ja {0} を検査できませんでした。
@@ motore non disponibile
en engine not available
es motor no disponible
fr moteur indisponible
de Engine nicht verfügbar
pt motor indisponível
pl silnik niedostępny
ru движок недоступен
zh 引擎不可用
ja エンジン利用不可
@@ Elenco minacce
en Threat list
es Lista de amenazas
fr Liste de menaces
de Bedrohungsliste
pt Lista de ameaças
pl Lista zagrożeń
ru Список угроз
zh 威胁列表
ja 脅威リスト
@@ Impronta nota: {0}...
en Known fingerprint: {0}...
es Huella conocida: {0}...
fr Empreinte connue : {0}...
de Bekannter Fingerabdruck: {0}...
pt Impressão conhecida: {0}...
pl Znany odcisk: {0}...
ru Известный отпечаток: {0}...
zh 已知指纹：{0}...
ja 既知の指紋: {0}...
@@ Minaccia nell'archivio: {0}
en Threat inside the archive: {0}
es Amenaza dentro del comprimido: {0}
fr Menace dans l'archive : {0}
de Bedrohung im Archiv: {0}
pt Ameaça dentro do compactado: {0}
pl Zagrożenie w archiwum: {0}
ru Угроза в архиве: {0}
zh 压缩包内的威胁：{0}
ja 圧縮ファイル内の脅威: {0}
@@ Doppia estensione: finge di essere un documento o una foto
en Double extension: pretends to be a document or a photo
es Doble extensión: finge ser un documento o una foto
fr Double extension : se fait passer pour un document ou une photo
de Doppelte Endung: gibt sich als Dokument oder Foto aus
pt Extensão dupla: finge ser um documento ou uma foto
pl Podwójne rozszerzenie: udaje dokument lub zdjęcie
ru Двойное расширение: притворяется документом или фото
zh 双扩展名：伪装成文档或照片
ja 二重拡張子: 文書や写真になりすましています
@@ controllato solo in parte
en only partly checked
es revisado solo en parte
fr vérifié en partie seulement
de nur teilweise geprüft
pt verificado só em parte
pl sprawdzony tylko częściowo
ru проверен лишь частично
zh 仅部分检查
ja 一部のみ検査
@@ nessuna minaccia
en no threats
es ninguna amenaza
fr aucune menace
de keine Bedrohung
pt nenhuma ameaça
pl brak zagrożeń
ru угроз нет
zh 无威胁
ja 脅威なし
@@ {0} era appena partito ed è una minaccia: chiuso e spostato in quarantena.
en {0} had just started and is a threat: closed and moved to quarantine.
es {0} acababa de arrancar y es una amenaza: cerrado y puesto en cuarentena.
fr {0} venait de démarrer et c'est une menace : fermé et mis en quarantaine.
de {0} wurde gerade gestartet und ist eine Bedrohung: beendet und in Quarantäne verschoben.
pt {0} tinha acabado de iniciar e é uma ameaça: fechado e colocado em quarentena.
pl {0} właśnie się uruchomił i jest zagrożeniem: zamknięto i przeniesiono do kwarantanny.
ru {0} только что запустился и является угрозой: закрыт и помещён в карантин.
zh {0} 刚刚启动且是威胁：已结束并移入隔离区。
ja {0} は起動直後で脅威のため、終了して隔離しました。
@@ Minaccia in {0}: spostato in quarantena.
en Threat in {0}: moved to quarantine.
es Amenaza en {0}: puesta en cuarentena.
fr Menace dans {0} : mise en quarantaine.
de Bedrohung in {0}: in Quarantäne verschoben.
pt Ameaça em {0}: colocada em quarentena.
pl Zagrożenie w {0}: przeniesiono do kwarantanny.
ru Угроза в {0}: перемещено в карантин.
zh {0} 中的威胁：已移入隔离区。
ja {0} の脅威: 隔離しました。
@@ {0} si è aggiunto ai programmi che partono con Windows. Se non lo volevi: Mio Antivirus, Strumenti, Programmi all'avvio.
en {0} has added itself to the programs that start with Windows. If you did not want it: Mio Antivirus, Tools, Startup programs.
es {0} se ha añadido a los programas que arrancan con Windows. Si no lo querías: Mio Antivirus, Herramientas, Programas de inicio.
fr {0} s'est ajouté aux programmes qui démarrent avec Windows. Si vous ne le vouliez pas : Mio Antivirus, Outils, Programmes au démarrage.
de {0} hat sich in die Programme eingetragen, die mit Windows starten. Falls du das nicht wolltest: Mio Antivirus, Werkzeuge, Autostart-Programme.
pt {0} se adicionou aos programas que iniciam com o Windows. Se você não queria: Mio Antivirus, Ferramentas, Programas de inicialização.
pl {0} dodał się do programów uruchamianych z Windows. Jeśli tego nie chciałeś: Mio Antivirus, Narzędzia, Programy startowe.
ru {0} добавился в программы, запускающиеся вместе с Windows. Если вы этого не хотели: Mio Antivirus, «Инструменты», «Автозагрузка».
zh {0} 已将自己加入随 Windows 启动的程序。如果你并不想要：Mio Antivirus、“工具”、“启动项”。
ja {0} が Windows と一緒に起動するプログラムに追加されました。心当たりがなければ: Mio Antivirus、「ツール」、「スタートアップ」。
@@  (Windows può chiedere il permesso di amministratore)
en  (Windows may ask for administrator permission)
es  (Windows puede pedir permiso de administrador)
fr  (Windows peut demander l'autorisation d'administrateur)
de  (Windows kann nach Administratorrechten fragen)
pt  (o Windows pode pedir permissão de administrador)
pl  (Windows może poprosić o uprawnienia administratora)
ru  (Windows может запросить права администратора)
zh  （Windows 可能会请求管理员权限）
ja  （Windows が管理者の許可を求めることがあります）
@@ Si è aggiunto ai programmi che partono con Windows:\n\n{0}\n{1}\n\nNon lo riconosco come programma firmato. Se non sai che cos'è, disattivalo{2}.
en This has added itself to the programs that start with Windows:\n\n{0}\n{1}\n\nI do not recognise it as a signed program. If you do not know what it is, disable it{2}.
es Se ha añadido a los programas que arrancan con Windows:\n\n{0}\n{1}\n\nNo lo reconozco como programa firmado. Si no sabes qué es, desactívalo{2}.
fr Ceci s'est ajouté aux programmes qui démarrent avec Windows :\n\n{0}\n{1}\n\nJe ne le reconnais pas comme programme signé. Si vous ne savez pas ce que c'est, désactivez-le{2}.
de Neu in den Programmen, die mit Windows starten:\n\n{0}\n{1}\n\nIch erkenne es nicht als signiertes Programm. Wenn du nicht weißt, was es ist, deaktiviere es{2}.
pt Foi adicionado aos programas que iniciam com o Windows:\n\n{0}\n{1}\n\nNão o reconheço como programa assinado. Se não souber o que é, desative-o{2}.
pl Do programów uruchamianych z Windows dodało się:\n\n{0}\n{1}\n\nNie rozpoznaję tego jako podpisanego programu. Jeśli nie wiesz, co to jest, wyłącz go{2}.
ru В программы, запускающиеся с Windows, добавилось:\n\n{0}\n{1}\n\nЯ не распознаю это как подписанную программу. Если не знаете, что это, отключите{2}.
zh 有内容加入了随 Windows 启动的程序：\n\n{0}\n{1}\n\n它不是可识别的签名程序。如果不知道它是什么，请禁用{2}。
ja Windows と一緒に起動するプログラムに追加されました:\n\n{0}\n{1}\n\n署名されたプログラムとして認識できません。何かわからない場合は無効にしてください{2}。
@@ Disattivalo
en Disable it
es Desactivarlo
fr Le désactiver
de Deaktivieren
pt Desativar
pl Wyłącz go
ru Отключить
zh 禁用它
ja 無効にする
@@ Lascialo
en Leave it
es Dejarlo
fr Le laisser
de Behalten
pt Deixar
pl Zostaw go
ru Оставить
zh 保留它
ja そのままにする
@@ Nuova estensione in {0}: {1}\nRischio {2}: {3}.\n\nSe non l'hai aggiunta tu, rimuovila da {4}: Menu, Estensioni, Gestisci estensioni.
en New extension in {0}: {1}\n{2} risk: {3}.\n\nIf you did not add it, remove it from {4}: Menu, Extensions, Manage extensions.
es Nueva extensión en {0}: {1}\nRiesgo {2}: {3}.\n\nSi no la has añadido tú, quítala de {4}: Menú, Extensiones, Gestionar extensiones.
fr Nouvelle extension dans {0} : {1}\nRisque {2} : {3}.\n\nSi vous ne l'avez pas ajoutée, supprimez-la de {4} : Menu, Extensions, Gérer les extensions.
de Neue Erweiterung in {0}: {1}\nRisiko {2}: {3}.\n\nWenn du sie nicht hinzugefügt hast, entferne sie in {4}: Menü, Erweiterungen, Erweiterungen verwalten.
pt Nova extensão em {0}: {1}\nRisco {2}: {3}.\n\nSe você não a adicionou, remova-a de {4}: Menu, Extensões, Gerenciar extensões.
pl Nowe rozszerzenie w {0}: {1}\nRyzyko {2}: {3}.\n\nJeśli nie dodałeś go sam, usuń je z {4}: Menu, Rozszerzenia, Zarządzaj rozszerzeniami.
ru Новое расширение в {0}: {1}\nРиск {2}: {3}.\n\nЕсли вы его не добавляли, удалите из {4}: меню, «Расширения», «Управление расширениями».
zh {0} 中新增扩展：{1}\n风险 {2}：{3}。\n\n如果不是你添加的，请在 {4} 中删除：菜单、扩展、管理扩展。
ja {0} に新しい拡張機能: {1}\nリスク {2}: {3}。\n\n自分で追加していない場合は、{4} で削除してください: メニュー、拡張機能、拡張機能の管理。
@@ Ho capito
en Got it
es Entendido
fr Compris
de Verstanden
pt Entendi
pl Rozumiem
ru Понятно
zh 知道了
ja 了解
@@ Hai collegato l'unità {0}. Per controllarla: tasto destro sull'unità, Scansiona con Mio Antivirus.
en You plugged in drive {0}. To check it: right-click the drive, Scan with Mio Antivirus.
es Has conectado la unidad {0}. Para revisarla: botón derecho sobre la unidad, Analizar con Mio Antivirus.
fr Vous avez branché le lecteur {0}. Pour le vérifier : clic droit sur le lecteur, Analyser avec Mio Antivirus.
de Du hast Laufwerk {0} angeschlossen. Zum Prüfen: Rechtsklick auf das Laufwerk, Mit Mio Antivirus scannen.
pt Você conectou a unidade {0}. Para verificá-la: botão direito na unidade, Verificar com Mio Antivirus.
pl Podłączyłeś dysk {0}. Aby go sprawdzić: prawy przycisk na dysku, Skanuj za pomocą Mio Antivirus.
ru Вы подключили диск {0}. Чтобы проверить его: правой кнопкой по диску, «Проверить с помощью Mio Antivirus».
zh 你接入了驱动器 {0}。要检查它：右键单击驱动器，选择“使用 Mio Antivirus 扫描”。
ja ドライブ {0} が接続されました。確認するには: ドライブを右クリックして「Mio Antivirus でスキャン」。
@@ Hai collegato un'unità ({0}).\nVuoi controllarla?
en You plugged in a drive ({0}).\nDo you want to check it?
es Has conectado una unidad ({0}).\n¿Quieres revisarla?
fr Vous avez branché un lecteur ({0}).\nVoulez-vous le vérifier ?
de Du hast ein Laufwerk angeschlossen ({0}).\nMöchtest du es prüfen?
pt Você conectou uma unidade ({0}).\nQuer verificá-la?
pl Podłączyłeś dysk ({0}).\nChcesz go sprawdzić?
ru Вы подключили диск ({0}).\nПроверить его?
zh 你接入了一个驱动器（{0}）。\n要检查吗？
ja ドライブ（{0}）が接続されました。\n確認しますか？
@@ No, grazie
en No, thanks
es No, gracias
fr Non, merci
de Nein, danke
pt Não, obrigado
pl Nie, dziękuję
ru Нет, спасибо
zh 不用了
ja いいえ
@@ Scansiona
en Scan
es Analizar
fr Analyser
de Scannen
pt Verificar
pl Skanuj
ru Проверить
zh 扫描
ja スキャン
@@ C'è già un'operazione in corso: controllo {0} appena finisce.
en An operation is already in progress: I will check {0} as soon as it ends.
es Ya hay una operación en curso: revisaré {0} en cuanto termine.
fr Une opération est déjà en cours : je vérifierai {0} dès qu'elle sera finie.
de Es läuft bereits ein Vorgang: Ich prüfe {0}, sobald er fertig ist.
pt Já há uma operação em andamento: vou verificar {0} assim que terminar.
pl Trwa już inna operacja: sprawdzę {0}, gdy się skończy.
ru Уже выполняется другая операция: проверю {0}, как только она закончится.
zh 已有操作正在进行：完成后立即检查 {0}。
ja 別の処理が実行中です。終わり次第 {0} を確認します。
@@ Chiavetta USB
en USB stick
es Memoria USB
fr Clé USB
de USB-Stick
pt Pendrive
pl Pendrive
ru Флешка
zh U 盘
ja USB メモリー
@@ Scansione rapida settimanale avviata. Per fermarla: tasto destro sull'icona, Ferma scansione.
en Weekly quick scan started. To stop it: right-click the icon, Stop scan.
es Análisis rápido semanal iniciado. Para detenerlo: botón derecho sobre el icono, Detener análisis.
fr Analyse rapide hebdomadaire lancée. Pour l'arrêter : clic droit sur l'icône, Arrêter l'analyse.
de Wöchentlicher Schnellscan gestartet. Zum Stoppen: Rechtsklick auf das Symbol, Scan stoppen.
pt Verificação rápida semanal iniciada. Para pará-la: botão direito no ícone, Parar verificação.
pl Rozpoczęto cotygodniowe szybkie skanowanie. Aby zatrzymać: prawy przycisk na ikonie, Zatrzymaj skanowanie.
ru Запущена еженедельная быстрая проверка. Чтобы остановить: правой кнопкой по значку, «Остановить проверку».
zh 每周快速扫描已开始。要停止：右键单击图标，选择“停止扫描”。
ja 週次クイックスキャンを開始しました。停止するには: アイコンを右クリックして「スキャンを停止」。
@@ Seleziona prima uno o piu' risultati.
en Select one or more results first.
es Selecciona primero uno o más resultados.
fr Sélectionnez d'abord un ou plusieurs résultats.
de Wähle zuerst ein oder mehrere Ergebnisse.
pt Selecione primeiro um ou mais resultados.
pl Najpierw zaznacz jeden lub więcej wyników.
ru Сначала выберите один или несколько результатов.
zh 请先选择一个或多个结果。
ja 先に結果を1つ以上選択してください。
@@ Spostare {0} file in quarantena?
en Move {0} files to quarantine?
es ¿Poner {0} archivos en cuarentena?
fr Mettre {0} fichiers en quarantaine ?
de {0} Dateien in Quarantäne verschieben?
pt Colocar {0} arquivos em quarentena?
pl Przenieść do kwarantanny (plików: {0})?
ru Поместить в карантин (файлов: {0})?
zh 将 {0} 个文件移入隔离区？
ja {0} 個のファイルを隔離しますか？
@@ Non spostato (file di Windows): {0}
en Not moved (Windows file): {0}
es No movido (archivo de Windows): {0}
fr Non déplacé (fichier Windows) : {0}
de Nicht verschoben (Windows-Datei): {0}
pt Não movido (arquivo do Windows): {0}
pl Nie przeniesiono (plik Windows): {0}
ru Не перемещён (файл Windows): {0}
zh 未移动（Windows 文件）：{0}
ja 移動せず（Windows のファイル）: {0}
@@ In quarantena: {0}
en Quarantined: {0}
es En cuarentena: {0}
fr En quarantaine : {0}
de In Quarantäne: {0}
pt Em quarentena: {0}
pl W kwarantannie: {0}
ru В карантине: {0}
zh 已隔离：{0}
ja 隔離しました: {0}
@@ Segna come sicuro
en Mark as safe
es Marcar como seguro
fr Marquer comme sûr
de Als sicher markieren
pt Marcar como seguro
pl Oznacz jako bezpieczny
ru Отметить как безопасный
zh 标记为安全
ja 安全とマーク
@@ Segnare {0} file come sicuri?\nNon verranno piu' segnalati finche' restano identici.
en Mark {0} files as safe?\nThey will not be flagged again as long as they stay identical.
es ¿Marcar {0} archivos como seguros?\nNo se volverán a señalar mientras sigan siendo idénticos.
fr Marquer {0} fichiers comme sûrs ?\nIls ne seront plus signalés tant qu'ils restent identiques.
de {0} Dateien als sicher markieren?\nSie werden nicht mehr gemeldet, solange sie unverändert bleiben.
pt Marcar {0} arquivos como seguros?\nNão serão mais sinalizados enquanto continuarem idênticos.
pl Oznaczyć jako bezpieczne (plików: {0})?\nNie będą zgłaszane, dopóki pozostaną identyczne.
ru Отметить как безопасные (файлов: {0})?\nОни не будут отмечаться, пока остаются неизменными.
zh 将 {0} 个文件标记为安全？\n只要内容不变，以后不再提示。
ja {0} 個のファイルを安全とマークしますか？\n内容が変わらない限り通知されません。
@@ Approvato da te
en Approved by you
es Aprobado por ti
fr Approuvé par vous
de Von dir zugelassen
pt Aprovado por você
pl Zatwierdzony przez ciebie
ru Одобрено вами
zh 你已批准
ja あなたが承認
@@ Segnato come sicuro: {0}
en Marked as safe: {0}
es Marcado como seguro: {0}
fr Marqué comme sûr : {0}
de Als sicher markiert: {0}
pt Marcado como seguro: {0}
pl Oznaczono jako bezpieczny: {0}
ru Отмечен как безопасный: {0}
zh 已标记为安全：{0}
ja 安全とマークしました: {0}
@@ Impossibile leggere {0}: {1}
en Cannot read {0}: {1}
es No se puede leer {0}: {1}
fr Impossible de lire {0} : {1}
de {0} kann nicht gelesen werden: {1}
pt Não foi possível ler {0}: {1}
pl Nie można odczytać {0}: {1}
ru Не удаётся прочитать {0}: {1}
zh 无法读取 {0}：{1}
ja {0} を読み取れません: {1}
@@ Quarantena ({0})
en Quarantine ({0})
es Cuarentena ({0})
fr Quarantaine ({0})
de Quarantäne ({0})
pt Quarentena ({0})
pl Kwarantanna ({0})
ru Карантин ({0})
zh 隔离区 ({0})
ja 隔離 ({0})
@@ File messi in quarantena: sono isolati e rinominati, quindi non possono essere eseguiti.
en Quarantined files: they are isolated and renamed, so they cannot be run.
es Archivos en cuarentena: están aislados y renombrados, así que no se pueden ejecutar.
fr Fichiers mis en quarantaine : isolés et renommés, ils ne peuvent pas être exécutés.
de Dateien in Quarantäne: isoliert und umbenannt, sie können nicht ausgeführt werden.
pt Arquivos em quarentena: estão isolados e renomeados, então não podem ser executados.
pl Pliki w kwarantannie: są odizolowane i przemianowane, więc nie można ich uruchomić.
ru Файлы в карантине: изолированы и переименованы, поэтому запустить их нельзя.
zh 隔离区中的文件：已隔离并改名，无法运行。
ja 隔離したファイル: 分離して名前を変えているため、実行できません。
@@ Ripristina selezionati
en Restore selected
es Restaurar seleccionados
fr Restaurer la sélection
de Ausgewählte wiederherstellen
pt Restaurar selecionados
pl Przywróć zaznaczone
ru Восстановить выбранные
zh 还原所选
ja 選択した項目を復元
@@ Elimina definitivamente
en Delete permanently
es Eliminar definitivamente
fr Supprimer définitivement
de Endgültig löschen
pt Excluir definitivamente
pl Usuń trwale
ru Удалить навсегда
zh 永久删除
ja 完全に削除
@@ FALSO ALLARME · 
en FALSE ALARM · 
es FALSA ALARMA · 
fr FAUSSE ALERTE · 
de FEHLALARM · 
pt FALSO ALARME · 
pl FAŁSZYWY ALARM · 
ru ЛОЖНАЯ ТРЕВОГА · 
zh 误报 · 
ja 誤検出 · 
@@ Seleziona prima uno o piu' file.
en Select one or more files first.
es Selecciona primero uno o más archivos.
fr Sélectionnez d'abord un ou plusieurs fichiers.
de Wähle zuerst eine oder mehrere Dateien.
pt Selecione primeiro um ou mais arquivos.
pl Najpierw zaznacz jeden lub więcej plików.
ru Сначала выберите один или несколько файлов.
zh 请先选择一个或多个文件。
ja 先にファイルを1つ以上選択してください。
@@ Ripristina
en Restore
es Restaurar
fr Restaurer
de Wiederherstellen
pt Restaurar
pl Przywróć
ru Восстановить
zh 还原
ja 復元
@@ Ripristinare {0} file nella posizione originale?\nPotrebbero essere pericolosi.
en Restore {0} files to their original location?\nThey could be dangerous.
es ¿Restaurar {0} archivos a su ubicación original?\nPodrían ser peligrosos.
fr Restaurer {0} fichiers à leur emplacement d'origine ?\nIls pourraient être dangereux.
de {0} Dateien am ursprünglichen Ort wiederherstellen?\nSie könnten gefährlich sein.
pt Restaurar {0} arquivos ao local original?\nEles podem ser perigosos.
pl Przywrócić do pierwotnego miejsca (plików: {0})?\nMogą być niebezpieczne.
ru Восстановить на прежнее место (файлов: {0})?\nОни могут быть опасны.
zh 将 {0} 个文件还原到原位置？\n它们可能有危险。
ja {0} 個のファイルを元の場所に復元しますか？\n危険な可能性があります。
@@ Elimina
en Delete
es Eliminar
fr Supprimer
de Löschen
pt Excluir
pl Usuń
ru Удалить
zh 删除
ja 削除
@@ Eliminare definitivamente {0} file?\nL'operazione non si puo' annullare.
en Permanently delete {0} files?\nThis cannot be undone.
es ¿Eliminar definitivamente {0} archivos?\nNo se puede deshacer.
fr Supprimer définitivement {0} fichiers ?\nAction irréversible.
de {0} Dateien endgültig löschen?\nDas lässt sich nicht rückgängig machen.
pt Excluir definitivamente {0} arquivos?\nNão é possível desfazer.
pl Trwale usunąć (plików: {0})?\nTego nie da się cofnąć.
ru Удалить навсегда (файлов: {0})?\nОтменить будет нельзя.
zh 永久删除 {0} 个文件？\n此操作无法撤销。
ja {0} 個のファイルを完全に削除しますか？\n元に戻せません。
@@ mai
en never
es nunca
fr jamais
de nie
pt nunca
pl nigdy
ru никогда
zh 从未
ja なし
@@ alto
en high
es alto
fr élevé
de hoch
pt alto
pl wysokie
ru высокий
zh 高
ja 高
@@ medio
en medium
es medio
fr moyen
de mittel
pt médio
pl średnie
ru средний
zh 中
ja 中
@@ basso
en low
es bajo
fr faible
de niedrig
pt baixo
pl niskie
ru низкий
zh 低
ja 低
@@ attivo
en on
es activo
fr actif
de aktiv
pt ativo
pl aktywny
ru включён
zh 已开启
ja 有効
@@ attiva
en on
es activa
fr active
de aktiv
pt ativa
pl aktywna
ru включена
zh 已开启
ja 有効
@@ disattivato
en off
es desactivado
fr désactivé
de deaktiviert
pt desativado
pl wyłączony
ru отключён
zh 已关闭
ja 無効
@@ disattivata
en off
es desactivada
fr désactivée
de deaktiviert
pt desativada
pl wyłączona
ru отключена
zh 已关闭
ja 無効
@@ ATTIVA
en ON
es ACTIVA
fr ACTIVE
de AKTIV
pt ATIVA
pl AKTYWNA
ru ВКЛЮЧЕНА
zh 开启
ja 有効
@@ spenta
en off
es apagada
fr inactive
de aus
pt desligada
pl wyłączona
ru выключена
zh 关闭
ja オフ
@@ pronto
en ready
es listo
fr prêt
de bereit
pt pronto
pl gotowy
ru готов
zh 就绪
ja 準備完了
@@ tolto
en removed
es quitado
fr retiré
de entfernt
pt removido
pl usunięty
ru убрано
zh 已移除
ja 削除済み
@@ pulito
en clean
es limpio
fr sain
de sauber
pt limpo
pl czysty
ru чисто
zh 干净
ja 問題なし
@@ valida
en valid
es válida
fr valide
de gültig
pt válida
pl ważny
ru действительна
zh 有效
ja 有効
@@ riconosciuto
en recognised
es reconocido
fr reconnu
de erkannt
pt reconhecido
pl rozpoznany
ru распознан
zh 已识别
ja 認識済み
@@ firmato
en signed
es firmado
fr signé
de signiert
pt assinado
pl podpisany
ru подписан
zh 已签名
ja 署名あり
@@ calcolo...
en calculating...
es calculando...
fr calcul...
de wird berechnet...
pt calculando...
pl obliczanie...
ru подсчёт...
zh 计算中...
ja 計算中...
@@ ore
en at
es a las
fr à
de um
pt às
pl godz.
ru в
zh 时间
ja 時刻
@@ aggiornato
en up to date
es actualizado
fr à jour
de aktuell
pt atualizado
pl aktualny
ru обновлён
zh 已更新
ja 最新
@@ aggiornate
en up to date
es actualizadas
fr à jour
de aktuell
pt atualizadas
pl aktualne
ru обновлены
zh 已更新
ja 最新
@@ connessione...
en connecting...
es conectando...
fr connexion...
de Verbindung...
pt conectando...
pl łączenie...
ru подключение...
zh 连接中...
ja 接続中...
@@ controllo...
en checking...
es comprobando...
fr vérification...
de Prüfung...
pt verificando...
pl sprawdzanie...
ru проверка...
zh 检查中...
ja 確認中...
@@ segnalato
en flagged
es señalado
fr signalé
de gemeldet
pt sinalizado
pl zgłoszony
ru отмечен
zh 已提示
ja 通知
@@ Tipo
en Type
es Tipo
fr Type
de Typ
pt Tipo
pl Typ
ru Тип
zh 类型
ja 種類
@@ Segnalati
en Flagged
es Señalados
fr Signalés
de Gemeldet
pt Sinalizados
pl Zgłoszone
ru Отмечено
zh 提示
ja 検出
@@ Isolati
en Isolated
es Aislados
fr Isolés
de Isoliert
pt Isolados
pl Izolowane
ru Изолировано
zh 隔离
ja 隔離
@@ Durata
en Duration
es Duración
fr Durée
de Dauer
pt Duração
pl Czas
ru Длительность
zh 用时
ja 所要時間
@@ Programma avviato
en Program started
es Programa iniciado
fr Programme lancé
de Programmstart
pt Programa iniciado
pl Start programu
ru Запуск программы
zh 程序启动
ja プログラム起動
@@ Verifica
en Recheck
es Verificación
fr Vérification
de Nachprüfung
pt Reverificação
pl Weryfikacja
ru Перепроверка
zh 复查
ja 再確認
@@ Avvio automatico
en Automatic startup
es Inicio automático
fr Démarrage automatique
de Autostart
pt Inicialização automática
pl Autostart
ru Автозапуск
zh 开机启动
ja 自動起動
@@ Automatica
en Automatic
es Automático
fr Automatique
de Automatisch
pt Automática
pl Automatyczne
ru Автоматическая
zh 自动
ja 自動
@@ Registro
en Log
es Registro
fr Journal
de Protokoll
pt Registro
pl Dziennik
ru Журнал
zh 日志
ja ログ
@@ bloccato dalla protezione di Windows
en blocked by Windows protection
es bloqueado por la protección de Windows
fr bloqué par la protection Windows
de vom Windows-Schutz blockiert
pt bloqueado pela proteção do Windows
pl zablokowany przez ochronę Windows
ru заблокирован защитой Windows
zh 被 Windows 保护拦截
ja Windows の保護がブロック
@@ Motore aggiornato
en Engine updated
es Motor actualizado
fr Moteur mis à jour
de Engine aktualisiert
pt Motor atualizado
pl Silnik zaktualizowany
ru Движок обновлён
zh 引擎已更新
ja エンジン更新済み
@@ Motore NON aggiornato
en Engine NOT updated
es Motor NO actualizado
fr Moteur NON mis à jour
de Engine NICHT aktualisiert
pt Motor NÃO atualizado
pl Silnik NIE zaktualizowany
ru Движок НЕ обновлён
zh 引擎未更新
ja エンジン未更新
@@ Non sono riuscito a riattivare {0}.
en I could not re-enable {0}.
es No he podido reactivar {0}.
fr Je n'ai pas pu réactiver {0}.
de Ich konnte {0} nicht wieder aktivieren.
pt Não consegui reativar {0}.
pl Nie udało się ponownie włączyć: {0}.
ru Не удалось снова включить {0}.
zh 无法重新启用 {0}。
ja {0} を再び有効にできませんでした。
@@ Non sono riuscito a disattivare {0}.
en I could not disable {0}.
es No he podido desactivar {0}.
fr Je n'ai pas pu désactiver {0}.
de Ich konnte {0} nicht deaktivieren.
pt Não consegui desativar {0}.
pl Nie udało się wyłączyć: {0}.
ru Не удалось отключить {0}.
zh 无法禁用 {0}。
ja {0} を無効にできませんでした。
@@ Firme del motore NON aggiornate: il server ha messo in pausa i download fino alle {0}. Per ora restano quelle già scaricate; riprovo da solo dopo.
en Engine signatures NOT updated: the server has paused downloads until {0}. For now the ones already downloaded stay; I will try again by myself later.
es Firmas del motor NO actualizadas: el servidor ha pausado las descargas hasta las {0}. Por ahora se mantienen las ya descargadas; lo reintentaré solo más tarde.
fr Signatures du moteur NON mises à jour : le serveur a suspendu les téléchargements jusqu'à {0}. Pour l'instant celles déjà téléchargées restent ; je réessaierai seul plus tard.
de Engine-Signaturen NICHT aktualisiert: Der Server pausiert die Downloads bis {0}. Vorerst bleiben die bereits geladenen; ich versuche es später selbst erneut.
pt Assinaturas do motor NÃO atualizadas: o servidor pausou os downloads até {0}. Por enquanto ficam as já baixadas; tentarei de novo sozinho mais tarde.
pl Sygnatury silnika NIE zaktualizowane: serwer wstrzymał pobieranie do {0}. Na razie zostają już pobrane; spróbuję sam później.
ru Сигнатуры движка НЕ обновлены: сервер приостановил загрузки до {0}. Пока остаются уже загруженные; позже попробую снова сам.
zh 引擎特征未更新：服务器暂停下载直到 {0}。目前保留已下载的版本；稍后我会自动重试。
ja エンジン定義は更新されていません: サーバーが {0} までダウンロードを停止しています。当面はダウンロード済みのものを使い、後で自動的に再試行します。
@@ {0} MB scaricati ({1} MB/s)
en {0} MB downloaded ({1} MB/s)
es {0} MB descargados ({1} MB/s)
fr {0} Mo téléchargés ({1} Mo/s)
de {0} MB geladen ({1} MB/s)
pt {0} MB baixados ({1} MB/s)
pl {0} MB pobrano ({1} MB/s)
ru {0} МБ загружено ({1} МБ/с)
zh {0} MB 已下载（{1} MB/s）
ja {0} MB ダウンロード済み（{1} MB/s）
@@ {0} MB scaricati
en {0} MB downloaded
es {0} MB descargados
fr {0} Mo téléchargés
de {0} MB geladen
pt {0} MB baixados
pl {0} MB pobrano
ru {0} МБ загружено
zh {0} MB 已下载
ja {0} MB ダウンロード済み
@@ {0} (server delle firme in pausa)
en {0} (signature server paused)
es {0} (servidor de firmas en pausa)
fr {0} (serveur de signatures en pause)
de {0} (Signaturserver pausiert)
pt {0} (servidor de assinaturas em pausa)
pl {0} (serwer sygnatur wstrzymany)
ru {0} (сервер сигнатур на паузе)
zh {0}（特征服务器暂停中）
ja {0}（定義サーバー停止中）
@@ {0} (interrotto)
en {0} (stopped)
es {0} (interrumpido)
fr {0} (interrompu)
de {0} (abgebrochen)
pt {0} (interrompido)
pl {0} (przerwano)
ru {0} (прервано)
zh {0}（已中断）
ja {0}（中断）
@@ {0} (interrotta)
en {0} (stopped)
es {0} (interrumpida)
fr {0} (interrompue)
de {0} (abgebrochen)
pt {0} (interrompida)
pl {0} (przerwana)
ru {0} (прервана)
zh {0}（已中断）
ja {0}（中断）
@@ {0} - {1} volte oggi
en {0} - {1} times today
es {0} - {1} veces hoy
fr {0} - {1} fois aujourd'hui
de {0} - {1}-mal heute
pt {0} - {1} vezes hoje
pl {0} - dziś razy: {1}
ru {0} - сегодня раз: {1}
zh {0} - 今天 {1} 次
ja {0} - 今日 {1} 回
@@ Secondo motore: {0} file controllati.
en Second engine: {0} files checked.
es Segundo motor: {0} archivos revisados.
fr Second moteur : {0} fichiers vérifiés.
de Zweite Engine: {0} Dateien geprüft.
pt Segundo motor: {0} arquivos verificados.
pl Drugi silnik: sprawdzone pliki: {0}.
ru Второй движок: проверено файлов: {0}.
zh 第二引擎：已检查 {0} 个文件。
ja 第2エンジン: {0} ファイルを検査。
@@ Secondo motore: {0} file controllati, {1} non necessari perche' firmati.
en Second engine: {0} files checked, {1} not needed because signed.
es Segundo motor: {0} archivos revisados, {1} no necesarios por estar firmados.
fr Second moteur : {0} fichiers vérifiés, {1} inutiles car signés.
de Zweite Engine: {0} Dateien geprüft, {1} nicht nötig, da signiert.
pt Segundo motor: {0} arquivos verificados, {1} desnecessários por serem assinados.
pl Drugi silnik: sprawdzone pliki: {0}, zbędne, bo podpisane: {1}.
ru Второй движок: проверено файлов: {0}, не нужны (подписаны): {1}.
zh 第二引擎：已检查 {0} 个文件，{1} 个因已签名无需检查。
ja 第2エンジン: {0} ファイルを検査、{1} 件は署名があるため不要。
@@ Secondo motore: {0} file controllati, {1} non riusciti.
en Second engine: {0} files checked, {1} failed.
es Segundo motor: {0} archivos revisados, {1} fallidos.
fr Second moteur : {0} fichiers vérifiés, {1} échecs.
de Zweite Engine: {0} Dateien geprüft, {1} fehlgeschlagen.
pt Segundo motor: {0} arquivos verificados, {1} falharam.
pl Drugi silnik: sprawdzone pliki: {0}, nieudane: {1}.
ru Второй движок: проверено файлов: {0}, не удалось: {1}.
zh 第二引擎：已检查 {0} 个文件，{1} 个失败。
ja 第2エンジン: {0} ファイルを検査、{1} 件は失敗。
@@ Secondo motore: {0} file controllati, {1} non necessari perche' firmati, {2} non riusciti.
en Second engine: {0} files checked, {1} not needed because signed, {2} failed.
es Segundo motor: {0} archivos revisados, {1} no necesarios por estar firmados, {2} fallidos.
fr Second moteur : {0} fichiers vérifiés, {1} inutiles car signés, {2} échecs.
de Zweite Engine: {0} Dateien geprüft, {1} nicht nötig, da signiert, {2} fehlgeschlagen.
pt Segundo motor: {0} arquivos verificados, {1} desnecessários por serem assinados, {2} falharam.
pl Drugi silnik: sprawdzone pliki: {0}, zbędne, bo podpisane: {1}, nieudane: {2}.
ru Второй движок: проверено файлов: {0}, не нужны (подписаны): {1}, не удалось: {2}.
zh 第二引擎：已检查 {0} 个文件，{1} 个因已签名无需检查，{2} 个失败。
ja 第2エンジン: {0} ファイルを検査、{1} 件は署名があるため不要、{2} 件は失敗。
@@ File sospetto: {0}. Apri Mio Antivirus e guarda File sospetti.
en Suspicious file: {0}. Open Mio Antivirus and look at Suspicious files.
es Archivo sospechoso: {0}. Abre Mio Antivirus y mira Archivos sospechosos.
fr Fichier suspect : {0}. Ouvrez Mio Antivirus et regardez Fichiers suspects.
de Verdächtige Datei: {0}. Öffne Mio Antivirus und sieh unter Verdächtige Dateien nach.
pt Arquivo suspeito: {0}. Abra o Mio Antivirus e veja Arquivos suspeitos.
pl Podejrzany plik: {0}. Otwórz Mio Antivirus i zajrzyj do Podejrzanych plików.
ru Подозрительный файл: {0}. Откройте Mio Antivirus и загляните в «Подозрительные файлы».
zh 可疑文件：{0}。请打开 Mio Antivirus 查看“可疑文件”。
ja 不審なファイル: {0}。Mio Antivirus を開いて「不審なファイル」を確認してください。
@@ Programma sospetto in funzione: {0}. Apri Mio Antivirus e guarda File sospetti.
en Suspicious program running: {0}. Open Mio Antivirus and look at Suspicious files.
es Programa sospechoso en ejecución: {0}. Abre Mio Antivirus y mira Archivos sospechosos.
fr Programme suspect en cours d'exécution : {0}. Ouvrez Mio Antivirus et regardez Fichiers suspects.
de Verdächtiges Programm läuft: {0}. Öffne Mio Antivirus und sieh unter Verdächtige Dateien nach.
pt Programa suspeito em execução: {0}. Abra o Mio Antivirus e veja Arquivos suspeitos.
pl Działa podejrzany program: {0}. Otwórz Mio Antivirus i zajrzyj do Podejrzanych plików.
ru Работает подозрительная программа: {0}. Откройте Mio Antivirus и загляните в «Подозрительные файлы».
zh 有可疑程序正在运行：{0}。请打开 Mio Antivirus 查看“可疑文件”。
ja 不審なプログラムが実行中です: {0}。Mio Antivirus を開いて「不審なファイル」を確認してください。
@@ Doppio controllo di Windows sui file letti dal motore: {0}
en Windows double check on the files read by the engine: {0}
es Doble control de Windows en los archivos que lee el motor: {0}
fr Double contrôle de Windows sur les fichiers lus par le moteur : {0}
de Doppelte Prüfung durch Windows bei den von der Engine gelesenen Dateien: {0}
pt Dupla verificação do Windows nos arquivos lidos pelo motor: {0}
pl Podwójna kontrola Windows plików czytanych przez silnik: {0}
ru Двойная проверка Windows файлов, читаемых движком: {0}
zh Windows 对引擎读取文件的双重检查：{0}
ja エンジンが読むファイルの Windows による二重チェック: {0}
@@ {0} / {1} file  -  tempo rimasto circa {2}  -  file grandi e archivi, i piu' lenti: {3}
en {0} / {1} files  -  about {2} left  -  large files and archives, the slowest ones: {3}
es {0} / {1} archivos  -  tiempo restante aprox. {2}  -  archivos grandes y comprimidos, los más lentos: {3}
fr {0} / {1} fichiers  -  reste environ {2}  -  gros fichiers et archives, les plus lents : {3}
de {0} / {1} Dateien  -  noch etwa {2}  -  große Dateien und Archive, die langsamsten: {3}
pt {0} / {1} arquivos  -  tempo restante cerca de {2}  -  arquivos grandes e compactados, os mais lentos: {3}
pl {0} / {1} plików  -  pozostało około {2}  -  duże pliki i archiwa, najwolniejsze: {3}
ru {0} / {1} файлов  -  осталось примерно {2}  -  большие файлы и архивы, самые медленные: {3}
zh {0} / {1} 个文件  -  预计剩余 {2}  -  大文件和压缩包中最慢的：{3}
ja {0} / {1} ファイル  -  残り約 {2}  -  大きなファイルと圧縮ファイル（特に遅いもの）: {3}
@@ Verifica online
en Online check
es Verificación online
fr Vérification en ligne
de Online-Prüfung
pt Verificação online
pl Weryfikacja online
ru Онлайн-проверка
zh 在线检查
ja オンライン確認
@@ Controlla online
en Check online
es Comprobar online
fr Vérifier en ligne
de Online ansehen
pt Ver online
pl Sprawdź online
ru Проверить онлайн
zh 在线查看
ja オンラインで調べる
@@ segnalato da {0}% degli antivirus
en flagged by {0}% of antiviruses
es señalado por el {0}% de antivirus
fr signalé par {0} % des antivirus
de von {0} % der Virenscanner gemeldet
pt sinalizado por {0}% dos antivírus
pl zgłaszany przez {0}% antywirusów
ru отмечен {0}% антивирусов
zh {0}% 的杀毒软件报告
ja {0}%のウイルス対策ソフトが報告
@@ SICURO (verifica online)
en SAFE (online check)
es SEGURO (verificación online)
fr SÛR (vérification en ligne)
de SICHER (Online-Prüfung)
pt SEGURO (verificação online)
pl BEZPIECZNY (weryfikacja online)
ru БЕЗОПАСЕН (онлайн-проверка)
zh 安全（在线检查）
ja 安全（オンライン確認）
@@ file sospetti
en suspicious files
es archivos sospechosos
fr fichiers suspects
de verdächtige Dateien
pt arquivos suspeitos
pl podejrzane pliki
ru подозрительные файлы
zh 可疑文件
ja 不審なファイル
@@ pochi antivirus lo segnalano
en only a few engines flag it
es solo lo señalan unos pocos
fr peu d'antivirus le signalent
de nur wenige melden sie
pt poucos antivírus o sinalizam
pl mało antywirusów go wykrywa
ru отмечают лишь немногие
zh 仅少数软件标记
ja 検出はごく一部
@@ Guardia documenti
en Document guard
es Guardia de documentos
fr Garde des documents
de Dokumentenwächter
pt Vigia de documentos
pl Strażnik dokumentów
ru Страж документов
zh 文档守护
ja ドキュメント監視
@@ Autodifesa
en Self-defence
es Autodefensa
fr Autodéfense
de Selbstschutz
pt Autodefesa
pl Samoobrona
ru Самозащита
zh 自我保护
ja 自己防衛
@@ Un programma stava modificando i tuoi documenti: l'ho messo in pausa.
en A program was changing your documents: I paused it.
es Un programa estaba modificando tus documentos: lo he puesto en pausa.
fr Un programme modifiait vos documents : je l'ai mis en pause.
de Ein Programm hat deine Dokumente verändert: Ich habe es angehalten.
pt Um programa estava modificando seus documentos: eu o pausei.
pl Program zmieniał twoje dokumenty: wstrzymałem go.
ru Программа изменяла ваши документы: я её приостановил.
zh 有程序正在修改你的文档：我已将它暂停。
ja プログラムがドキュメントを書き換えていたため、一時停止しました。
@@ Finché non scegli resta fermo. Se non lo riconosci, chiudilo.
en It stays frozen until you choose. If you don't recognise it, close it.
es Seguirá detenido hasta que elijas. Si no lo reconoces, ciérralo.
fr Il reste figé tant que vous n'avez pas choisi. Si vous ne le reconnaissez pas, fermez-le.
de Es bleibt angehalten, bis du entscheidest. Wenn du es nicht kennst, schließe es.
pt Ele fica parado até você escolher. Se não o reconhecer, feche-o.
pl Pozostaje wstrzymany, dopóki nie wybierzesz. Jeśli go nie znasz, zamknij go.
ru Она останется на паузе, пока вы не выберете. Если вы её не знаете, закройте её.
zh 在你做出选择之前它会一直暂停。如果你不认识它，就把它关闭。
ja 選ぶまで停止したままです。心当たりがなければ終了してください。
@@ Programma
en Program
es Programa
fr Programme
de Programm
pt Programa
pl Program
ru Программа
zh 程序
ja プログラム
@@ Chiudi e metti in quarantena
en Close and quarantine
es Cerrar y poner en cuarentena
fr Fermer et mettre en quarantaine
de Schließen und in Quarantäne
pt Fechar e pôr em quarentena
pl Zamknij i do kwarantanny
ru Закрыть и в карантин
zh 关闭并隔离
ja 終了して隔離する
@@ È un mio programma: riattivalo
en It's my program: resume it
es Es un programa mío: reanudarlo
fr C'est mon programme : le relancer
de Das ist mein Programm: fortsetzen
pt É um programa meu: retomar
pl To mój program: wznów go
ru Это моя программа: возобновить
zh 这是我的程序：让它继续
ja 自分のプログラムです：再開する
@@ Guardia documenti: ho messo in pausa {0}.
en Document guard: I paused {0}.
es Guardia de documentos: he puesto en pausa {0}.
fr Garde des documents : j'ai mis en pause {0}.
de Dokumentenwächter: Ich habe {0} angehalten.
pt Vigia de documentos: pausei {0}.
pl Strażnik dokumentów: wstrzymałem {0}.
ru Страж документов: я приостановил {0}.
zh 文档守护：我已暂停 {0}。
ja ドキュメント監視：{0} を一時停止しました。
@@ Guardia documenti: non riesco a fermare {0}. Spegni il computer.
en Document guard: I cannot stop {0}. Shut down the computer.
es Guardia de documentos: no consigo detener {0}. Apaga el equipo.
fr Garde des documents : impossible d'arrêter {0}. Éteignez l'ordinateur.
de Dokumentenwächter: Ich kann {0} nicht anhalten. Fahre den Computer herunter.
pt Vigia de documentos: não consigo parar {0}. Desligue o computador.
pl Strażnik dokumentów: nie mogę zatrzymać {0}. Wyłącz komputer.
ru Страж документов: не удаётся остановить {0}. Выключите компьютер.
zh 文档守护：无法阻止 {0}。请关闭电脑。
ja ドキュメント監視：{0} を停止できません。パソコンの電源を切ってください。
@@ Guardia documenti: qualcosa sta cambiando i tuoi file, ma nessun programma sconosciuto sta scrivendo. Se non sei stato tu, fai una scansione.
en Document guard: something is changing your files, but no unknown program is writing. If it isn't you, run a scan.
es Guardia de documentos: algo está cambiando tus archivos, pero ningún programa desconocido está escribiendo. Si no eres tú, haz un análisis.
fr Garde des documents : quelque chose modifie vos fichiers, mais aucun programme inconnu n'est en train d'écrire. Si ce n'est pas vous, lancez une analyse.
de Dokumentenwächter: Etwas verändert deine Dateien, aber kein unbekanntes Programm schreibt gerade. Wenn du das nicht bist, starte einen Scan.
pt Vigia de documentos: algo está alterando seus arquivos, mas nenhum programa desconhecido está gravando. Se não for você, faça uma verificação.
pl Strażnik dokumentów: coś zmienia twoje pliki, ale żaden nieznany program teraz nie zapisuje. Jeśli to nie ty, uruchom skanowanie.
ru Страж документов: что-то изменяет ваши файлы, но ни одна неизвестная программа сейчас не пишет. Если это не вы, запустите проверку.
zh 文档守护：有东西正在改动你的文件，但没有任何未知程序在写入。如果不是你本人操作，请进行一次扫描。
ja ドキュメント監視：何かがファイルを書き換えていますが、書き込み中の不明なプログラムはありません。心当たりがなければスキャンしてください。
@@ stava modificando i tuoi documenti
en it was changing your documents
es estaba modificando tus documentos
fr modifiait vos documents
de hat deine Dokumente verändert
pt estava modificando seus documentos
pl zmieniał twoje dokumenty
ru изменяла ваши документы
zh 正在修改你的文档
ja ドキュメントを書き換えていました
@@ Riattivato da te
en Resumed by you
es Reanudado por ti
fr Relancé par vous
de Von dir fortgesetzt
pt Retomado por você
pl Wznowiony przez ciebie
ru Возобновлено вами
zh 已由你恢复
ja 自分で再開
@@ Programma chiuso
en Program closed
es Programa cerrado
fr Programme fermé
de Programm geschlossen
pt Programa fechado
pl Program zamknięty
ru Программа закрыта
zh 程序已关闭
ja プログラムを終了しました
@@ Il programma si era chiuso all'improvviso: l'ho riaperto.
en The program had closed unexpectedly: I reopened it.
es El programa se había cerrado de repente: lo he vuelto a abrir.
fr Le programme s'était fermé brusquement : je l'ai rouvert.
de Das Programm wurde unerwartet beendet: Ich habe es wieder geöffnet.
pt O programa tinha fechado de repente: eu o reabri.
pl Program nieoczekiwanie się zamknął: otworzyłem go ponownie.
ru Программа неожиданно закрылась: я открыл её снова.
zh 程序曾意外关闭：我已重新打开。
ja プログラムが突然終了していたため、開き直しました。
@@ Qualcosa aveva tolto l'avvio automatico dell'antivirus: l'ho rimesso.
en Something had removed the antivirus from Windows startup: I put it back.
es Algo había quitado el antivirus del arranque de Windows: lo he vuelto a poner.
fr Quelque chose avait retiré l'antivirus du démarrage de Windows : je l'ai remis.
de Etwas hatte das Antivirus aus dem Windows-Start entfernt: Ich habe es wieder eingetragen.
pt Algo tinha tirado o antivírus da inicialização do Windows: coloquei de volta.
pl Coś usunęło antywirusa z autostartu Windows: przywróciłem wpis.
ru Что-то убрало антивирус из автозагрузки Windows: я вернул его.
zh 有东西把杀毒软件从 Windows 开机启动中删掉了：我已重新添加。
ja 何かがウイルス対策を Windows の自動起動から削除していたため、元に戻しました。
@@ File esca di Mio Antivirus: non modificarlo e non spostarlo. Serve a scoprire i programmi che cifrano i documenti.
en Mio Antivirus decoy file: do not change or move it. It is there to catch programs that encrypt documents.
es Archivo señuelo de Mio Antivirus: no lo modifiques ni lo muevas. Sirve para descubrir los programas que cifran documentos.
fr Fichier leurre de Mio Antivirus : ne le modifiez pas et ne le déplacez pas. Il sert à repérer les programmes qui chiffrent les documents.
de Köderdatei von Mio Antivirus: nicht ändern und nicht verschieben. Sie dient dazu, Programme zu entdecken, die Dokumente verschlüsseln.
pt Arquivo isca do Mio Antivirus: não o modifique nem o mova. Serve para descobrir os programas que criptografam documentos.
pl Plik-wabik Mio Antivirus: nie zmieniaj go ani nie przenoś. Służy do wykrywania programów szyfrujących dokumenty.
ru Файл-приманка Mio Antivirus: не изменяйте и не перемещайте его. Он нужен, чтобы обнаруживать программы, шифрующие документы.
zh Mio Antivirus 诱饵文件：请勿修改或移动。它用于发现加密文档的程序。
ja Mio Antivirus のおとりファイルです。変更したり移動したりしないでください。ドキュメントを暗号化するプログラムを見つけるためのものです。
@@ Autodifesa: i programmi senza permessi di amministratore non possono chiudere né sospendere l'antivirus. Se si chiude lo stesso (da Gestione attività o per un errore), si riapre da solo dopo qualche secondo: per chiuderlo davvero usa Esci dall'icona. Un virus con i permessi di amministratore, o fatto apposta, può riuscire a spegnerlo.
en Self-defence: programs without administrator rights cannot close or suspend the antivirus. If it closes anyway (from Task Manager or because of an error), it reopens by itself after a few seconds: to really close it, use Exit on the icon. A virus with administrator rights, or written on purpose, may manage to switch it off.
es Autodefensa: los programas sin permisos de administrador no pueden cerrar ni suspender el antivirus. Si aun así se cierra (desde el Administrador de tareas o por un error), vuelve a abrirse solo a los pocos segundos: para cerrarlo de verdad, usa Salir en el icono. Un virus con permisos de administrador, o hecho a propósito, puede conseguir apagarlo.
fr Autodéfense : les programmes sans droits d'administrateur ne peuvent ni fermer ni suspendre l'antivirus. S'il se ferme quand même (depuis le Gestionnaire des tâches ou à cause d'une erreur), il se rouvre tout seul après quelques secondes : pour le fermer vraiment, utilisez Quitter sur l'icône. Un virus avec les droits d'administrateur, ou fait exprès, peut réussir à l'éteindre.
de Selbstschutz: Programme ohne Administratorrechte können das Antivirus weder schließen noch anhalten. Wird es trotzdem beendet (über den Task-Manager oder durch einen Fehler), öffnet es sich nach ein paar Sekunden von selbst wieder: Um es wirklich zu schließen, nutze Beenden am Symbol. Ein Virus mit Administratorrechten oder ein eigens dafür geschriebener kann es abschalten.
pt Autodefesa: programas sem permissão de administrador não conseguem fechar nem suspender o antivírus. Se mesmo assim ele fechar (pelo Gerenciador de Tarefas ou por um erro), reabre sozinho depois de alguns segundos: para fechá-lo de verdade, use Sair no ícone. Um vírus com permissão de administrador, ou feito de propósito, pode conseguir desligá-lo.
pl Samoobrona: programy bez uprawnień administratora nie mogą zamknąć ani wstrzymać antywirusa. Jeśli mimo to się zamknie (z Menedżera zadań albo przez błąd), po kilku sekundach sam otworzy się ponownie: aby naprawdę go zamknąć, użyj Zakończ na ikonie. Wirus z uprawnieniami administratora albo napisany specjalnie może zdołać go wyłączyć.
ru Самозащита: программы без прав администратора не могут закрыть или приостановить антивирус. Если он всё же закроется (через Диспетчер задач или из-за ошибки), то через несколько секунд откроется сам: чтобы закрыть его по-настоящему, выберите «Выход» на значке. Вирус с правами администратора или написанный специально может суметь его отключить.
zh 自我保护：没有管理员权限的程序无法关闭或暂停本杀毒软件。如果它还是被关闭了（通过任务管理器或因为出错），几秒钟后会自行重新打开：要真正关闭它，请使用图标上的“退出”。拥有管理员权限或专门编写的病毒仍可能把它关掉。
ja 自己防衛：管理者権限のないプログラムは、このウイルス対策を終了させることも一時停止させることもできません。それでも終了した場合（タスク マネージャーやエラーなど）は、数秒後に自動的に開き直します。本当に終了するにはアイコンの「終了」を使ってください。管理者権限を持つウイルスや、専用に作られたものは停止できる可能性があります。
@@ Con "Controlla online" si apre nel browser l'analisi del file su un sito pubblico: parte solo l'impronta, mai il file.
en "Check online" opens the analysis of the file on a public website in your browser: only its fingerprint goes out, never the file.
es "Comprobar online" abre en el navegador el análisis del archivo en un sitio público: solo sale la huella, nunca el archivo.
fr « Vérifier en ligne » ouvre dans le navigateur l'analyse du fichier sur un site public : seule son empreinte part, jamais le fichier.
de „Online ansehen“ öffnet im Browser die Analyse der Datei auf einer öffentlichen Website: Nur ihr Fingerabdruck wird übertragen, nie die Datei.
pt "Ver online" abre no navegador a análise do arquivo em um site público: só sai a impressão digital, nunca o arquivo.
pl „Sprawdź online” otwiera w przeglądarce analizę pliku na publicznej stronie: wysyłany jest tylko jego odcisk, nigdy sam plik.
ru «Проверить онлайн» открывает в браузере анализ файла на общедоступном сайте: отправляется только его отпечаток, никогда сам файл.
zh “在线查看”会在浏览器中打开某个公共网站上对该文件的分析：发出去的只有指纹，绝不是文件本身。
ja 「オンラインで調べる」は、公開サイトにあるそのファイルの分析をブラウザーで開きます。送られるのは指紋だけで、ファイル本体は送られません。
@@ Terzo motore
en Third engine
es Tercer motor
fr Troisième moteur
de Dritte Engine
pt Terceiro motor
pl Trzeci silnik
ru Третий движок
zh 第三引擎
ja 第3エンジン
@@ Terzo motore: {0}
en Third engine: {0}
es Tercer motor: {0}
fr Troisième moteur : {0}
de Dritte Engine: {0}
pt Terceiro motor: {0}
pl Trzeci silnik: {0}
ru Третий движок: {0}
zh 第三引擎：{0}
ja 第3エンジン: {0}
@@ {0}Terzo motore: {1}
en {0}Third engine: {1}
es {0}Tercer motor: {1}
fr {0}Troisième moteur : {1}
de {0}Dritte Engine: {1}
pt {0}Terceiro motor: {1}
pl {0}Trzeci silnik: {1}
ru {0}Третий движок: {1}
zh {0}第三引擎：{1}
ja {0}第3エンジン: {1}
@@ Sembra dannoso (IA: {0}%)
en Looks harmful (AI: {0}%)
es Parece dañino (IA: {0}%)
fr Semble nuisible (IA : {0} %)
de Wirkt schädlich (KI: {0}%)
pt Parece nocivo (IA: {0}%)
pl Wygląda groźnie (AI: {0}%)
ru Похоже на вредное (ИИ: {0}%)
zh 疑似有害（AI：{0}%）
ja 有害の疑い（AI: {0}%）
@@ parere dell'IA: decidi tu
en AI opinion: you decide
es opinión de la IA: decide tú
fr avis de l'IA : à vous
de KI-Urteil: du entscheidest
pt parecer da IA: você decide
pl opinia AI: decydujesz
ru мнение ИИ: решать вам
zh AI 判断：由你决定
ja AIの判定: 要確認
@@ SOSPETTO: somiglia a un programma dannoso ({0}%)
en SUSPICIOUS: looks like a harmful program ({0}%)
es SOSPECHOSO: parece un programa dañino ({0}%)
fr SUSPECT : ressemble à un programme nuisible ({0} %)
de VERDÄCHTIG: sieht nach einem schädlichen Programm aus ({0}%)
pt SUSPEITO: parece um programa nocivo ({0}%)
pl PODEJRZANY: wygląda na szkodliwy program ({0}%)
ru ПОДОЗРИТЕЛЬНО: похоже на вредоносную программу ({0}%)
zh 可疑：疑似有害程序（{0}%）
ja 不審: 有害なプログラムの可能性があります（{0}%）
@@ nessun sospetto ({0}%)
en nothing suspicious ({0}%)
es ninguna sospecha ({0}%)
fr rien de suspect ({0} %)
de nichts Verdächtiges ({0}%)
pt nenhuma suspeita ({0}%)
pl nic podejrzanego ({0}%)
ru ничего подозрительного ({0}%)
zh 未发现可疑（{0}%）
ja 不審な点なし（{0}%）
@@ non è un programma leggibile
en not a readable program
es no es un programa legible
fr programme illisible
de kein lesbares Programm
pt não é um programa legível
pl to nie jest czytelny program
ru программу не удаётся прочитать
zh 无法读取的程序
ja 読み取れないプログラムです
@@ pronto.
en ready.
es listo.
fr prêt.
de bereit.
pt pronto.
pl gotowy.
ru готов.
zh 就绪。
ja 準備完了。
@@ installo i componenti (circa 20 MB, solo questa volta)...
en installing the components (about 20 MB, only this time)...
es instalando los componentes (unos 20 MB, solo esta vez)...
fr installation des composants (environ 20 Mo, cette fois seulement)...
de Komponenten werden installiert (etwa 20 MB, nur dieses Mal)...
pt instalando os componentes (cerca de 20 MB, só desta vez)...
pl instaluję składniki (około 20 MB, tylko ten raz)...
ru устанавливаю компоненты (около 20 МБ, только в этот раз)...
zh 正在安装组件（约 20 MB，仅此一次）……
ja コンポーネントをインストールしています（約20 MB、今回のみ）...
@@ componenti non installati, riprovo più avanti.
en components not installed, I will try again later.
es componentes no instalados, lo intento de nuevo más tarde.
fr composants non installés, je réessaierai plus tard.
de Komponenten nicht installiert, ich versuche es später noch einmal.
pt componentes não instalados, tento de novo mais tarde.
pl składniki niezainstalowane, spróbuję później.
ru компоненты не установлены, попробую позже.
zh 组件未安装成功，稍后重试。
ja コンポーネントをインストールできませんでした。後でもう一度試します。
@@ il file scaricato non è quello previsto: lo scarto.
en the downloaded file is not the expected one: discarded.
es el archivo descargado no es el esperado: lo descarto.
fr le fichier téléchargé n'est pas celui attendu : je l'écarte.
de die heruntergeladene Datei ist nicht die erwartete: verworfen.
pt o arquivo baixado não é o esperado: descartado.
pl pobrany plik nie jest tym oczekiwanym: odrzucam go.
ru скачанный файл не тот, что ожидался: отбрасываю.
zh 下载的文件与预期不符：已丢弃。
ja ダウンロードしたファイルが想定と異なるため破棄しました。
@@ non disponibile ora, riprovo più tardi.
en not available now, I will try again later.
es no disponible ahora, lo intento de nuevo más tarde.
fr indisponible pour le moment, je réessaierai plus tard.
de gerade nicht verfügbar, ich versuche es später noch einmal.
pt não disponível agora, tento de novo mais tarde.
pl teraz niedostępny, spróbuję później.
ru сейчас недоступен, попробую позже.
zh 暂时不可用，稍后重试。
ja 現在利用できません。後でもう一度試します。
@@ Terzo motore: {0} file controllati in {1}.
en Third engine: {0} files checked in {1}.
es Tercer motor: {0} archivos revisados en {1}.
fr Troisième moteur : {0} fichiers vérifiés en {1}.
de Dritte Engine: {0} Dateien in {1} geprüft.
pt Terceiro motor: {0} arquivos verificados em {1}.
pl Trzeci silnik: {0} plików sprawdzonych w {1}.
ru Третий движок: проверено файлов: {0} за {1}.
zh 第三引擎：用时 {1} 检查了 {0} 个文件。
ja 第3エンジン: {0} 件のファイルを {1} で検査しました。
@@ Terzo motore: {0} file controllati in {1}, {2} non riusciti.
en Third engine: {0} files checked in {1}, {2} failed.
es Tercer motor: {0} archivos revisados en {1}, {2} fallidos.
fr Troisième moteur : {0} fichiers vérifiés en {1}, {2} échecs.
de Dritte Engine: {0} Dateien in {1} geprüft, {2} fehlgeschlagen.
pt Terceiro motor: {0} arquivos verificados em {1}, {2} com falha.
pl Trzeci silnik: {0} plików sprawdzonych w {1}, {2} nieudanych.
ru Третий движок: проверено файлов: {0} за {1}, не удалось: {2}.
zh 第三引擎：用时 {1} 检查了 {0} 个文件，{2} 个失败。
ja 第3エンジン: {0} 件のファイルを {1} で検査しました（失敗 {2} 件）。
@@ Lavora con tre motori: il primo confronta i file con le firme di virus noti, il secondo con regole che riconoscono le famiglie di virus da come sono costruiti, il terzo è un'intelligenza artificiale che giudica anche programmi mai visti. In più confronta ogni programma con gli elenchi di impronte delle minacce.
en It works with three engines: the first compares files with the signatures of known viruses, the second uses rules that recognise virus families by how they are built, the third is an artificial intelligence that also judges programs never seen before. It also compares every program with the lists of threat fingerprints.
es Trabaja con tres motores: el primero compara los archivos con las firmas de virus conocidos, el segundo usa reglas que reconocen familias de virus por cómo están construidos, el tercero es una inteligencia artificial que juzga también programas nunca vistos. Además compara cada programa con las listas de huellas de amenazas.
fr Il travaille avec trois moteurs : le premier compare les fichiers aux signatures de virus connus, le deuxième utilise des règles qui reconnaissent les familles de virus à leur construction, le troisième est une intelligence artificielle qui juge aussi des programmes jamais vus. Il compare en outre chaque programme aux listes d'empreintes de menaces.
de Es arbeitet mit drei Engines: Die erste vergleicht Dateien mit den Signaturen bekannter Viren, die zweite nutzt Regeln, die Virenfamilien an ihrem Aufbau erkennen, die dritte ist eine künstliche Intelligenz, die auch nie gesehene Programme beurteilt. Außerdem vergleicht es jedes Programm mit den Listen der Bedrohungs-Fingerabdrücke.
pt Trabalha com três motores: o primeiro compara os arquivos com as assinaturas de vírus conhecidos, o segundo usa regras que reconhecem famílias de vírus pela forma como são construídos, o terceiro é uma inteligência artificial que julga também programas nunca vistos. Além disso, compara cada programa com as listas de impressões de ameaças.
pl Działa z trzema silnikami: pierwszy porównuje pliki z sygnaturami znanych wirusów, drugi używa reguł rozpoznających rodziny wirusów po budowie, trzeci to sztuczna inteligencja, która ocenia także programy nigdy wcześniej niewidziane. Ponadto porównuje każdy program z listami odcisków zagrożeń.
ru Работает с тремя движками: первый сравнивает файлы с сигнатурами известных вирусов, второй использует правила, распознающие семейства вирусов по их устройству, третий — искусственный интеллект, который оценивает и никогда не виденные программы. Кроме того, каждая программа сравнивается со списками отпечатков угроз.
zh 它使用三个引擎：第一个将文件与已知病毒的特征进行比对，第二个用规则按构造方式识别病毒家族，第三个是人工智能，对从未见过的程序也能作出判断。此外，它还会将每个程序与威胁指纹列表进行比对。
ja 3つのエンジンで動作します。1つ目は既知のウイルスの定義とファイルを照合し、2つ目は作られ方からウイルスの系統を見分けるルールを使い、3つ目は見たことのないプログラムも判定する人工知能です。さらに、すべてのプログラムを脅威の指紋リストと照合します。
@@ Terzo motore (intelligenza artificiale): guarda solo i programmi senza una firma valida, fuori dalle cartelle di Windows e dei programmi installati; le librerie solo se appena arrivate o in Download, Desktop e file temporanei. Non è una certezza e può sbagliare: quello che trova va in File sospetti, mai in quarantena da solo. Lavora tutto sul tuo computer, nessun file viene inviato.
en Third engine (artificial intelligence): it only looks at programs without a valid signature, outside the Windows folders and the installed programs; libraries only if they have just arrived or are in Downloads, Desktop or temporary files. It is not a certainty and can be wrong: what it finds goes to Suspicious files, never to quarantine by itself. Everything runs on your computer, no file is sent.
es Tercer motor (inteligencia artificial): solo mira los programas sin una firma válida, fuera de las carpetas de Windows y de los programas instalados; las bibliotecas solo si acaban de llegar o están en Descargas, Escritorio o archivos temporales. No es una certeza y puede equivocarse: lo que encuentra va a Archivos sospechosos, nunca a cuarentena por sí solo. Todo funciona en tu ordenador, no se envía ningún archivo.
fr Troisième moteur (intelligence artificielle) : il n'examine que les programmes sans signature valide, hors des dossiers de Windows et des programmes installés ; les bibliothèques seulement si elles viennent d'arriver ou se trouvent dans Téléchargements, Bureau ou les fichiers temporaires. Ce n'est pas une certitude et il peut se tromper : ce qu'il trouve va dans Fichiers suspects, jamais en quarantaine de lui-même. Tout se passe sur votre ordinateur, aucun fichier n'est envoyé.
de Dritte Engine (künstliche Intelligenz): Sie prüft nur Programme ohne gültige Signatur, außerhalb der Windows-Ordner und der installierten Programme; Bibliotheken nur, wenn sie gerade angekommen sind oder in Downloads, Desktop oder temporären Dateien liegen. Sie ist keine Gewissheit und kann sich irren: Was sie findet, kommt zu den verdächtigen Dateien und nie von selbst in Quarantäne. Alles läuft auf deinem Computer, es wird keine Datei gesendet.
pt Terceiro motor (inteligência artificial): examina apenas os programas sem assinatura válida, fora das pastas do Windows e dos programas instalados; as bibliotecas só se acabaram de chegar ou estão em Downloads, Área de Trabalho ou arquivos temporários. Não é uma certeza e pode errar: o que encontra vai para Arquivos suspeitos, nunca para a quarentena sozinho. Tudo funciona no seu computador, nenhum arquivo é enviado.
pl Trzeci silnik (sztuczna inteligencja): sprawdza tylko programy bez ważnego podpisu, poza folderami Windows i zainstalowanymi programami; biblioteki tylko wtedy, gdy właśnie się pojawiły albo są w Pobranych, na Pulpicie lub w plikach tymczasowych. To nie pewność i może się mylić: to, co znajdzie, trafia do Podejrzanych plików, nigdy samo do kwarantanny. Wszystko działa na twoim komputerze, żaden plik nie jest wysyłany.
ru Третий движок (искусственный интеллект): проверяет только программы без действительной подписи, вне папок Windows и установленных программ; библиотеки — только если они только что появились или лежат в Загрузках, на Рабочем столе или во временных файлах. Это не гарантия, и он может ошибаться: найденное попадает в Подозрительные файлы и никогда само не отправляется в карантин. Всё работает на вашем компьютере, ни один файл не отправляется.
zh 第三引擎（人工智能）：只检查没有有效签名、且不在 Windows 文件夹和已安装程序中的程序；库文件仅在刚刚到达或位于下载、桌面、临时文件时检查。它并非绝对可靠，可能出错：它发现的内容进入“可疑文件”，绝不会自行隔离。全部在你的电脑上运行，不发送任何文件。
ja 第3エンジン（人工知能）: 有効な署名のないプログラムのうち、Windows のフォルダーやインストール済みプログラム以外のものだけを調べます。ライブラリは、届いたばかりのものか、ダウンロード、デスクトップ、一時ファイルにあるものだけです。確実ではなく、間違うこともあります。見つけたものは「不審なファイル」に入り、勝手に隔離されることはありません。すべてお使いのコンピューター内で動作し、ファイルは送信されません。
@@ La prima volta il programma scarica anche i componenti e il modello del terzo motore (circa 20 MB).
en The first time the program also downloads the components and the model of the third engine (about 20 MB).
es La primera vez el programa descarga también los componentes y el modelo del tercer motor (unos 20 MB).
fr La première fois, le programme télécharge aussi les composants et le modèle du troisième moteur (environ 20 Mo).
de Beim ersten Mal lädt das Programm auch die Komponenten und das Modell der dritten Engine herunter (etwa 20 MB).
pt Na primeira vez o programa também baixa os componentes e o modelo do terceiro motor (cerca de 20 MB).
pl Za pierwszym razem program pobiera także składniki i model trzeciego silnika (około 20 MB).
ru В первый раз программа также скачивает компоненты и модель третьего движка (около 20 МБ).
zh 首次使用时，程序还会下载第三引擎的组件和模型（约 20 MB）。
ja 初回は、第3エンジンのコンポーネントとモデル（約20 MB）もダウンロードします。
@@ Scansiona questo percorso
en Scan this path
es Analizar esta ruta
fr Analyser ce chemin
de Diesen Pfad prüfen
pt Verificar este caminho
pl Skanuj tę ścieżkę
ru Проверить этот путь
zh 扫描此路径
ja このパスをスキャン
@@ Scansione completa (disco {0})
en Full scan (disk {0})
es Análisis completo (disco {0})
fr Analyse complète (disque {0})
de Vollständiger Scan (Laufwerk {0})
pt Verificação completa (disco {0})
pl Pełne skanowanie (dysk {0})
ru Полная проверка (диск {0})
zh 全盘扫描（{0} 盘）
ja フルスキャン（{0} ドライブ）
@@ Completa: controlla sempre tutto il disco C:.
en Full: always checks the whole C: disk.
es Completo: revisa siempre todo el disco C:.
fr Complète : vérifie toujours tout le disque C:.
de Vollständig: prüft immer das gesamte Laufwerk C:.
pt Completa: verifica sempre todo o disco C:.
pl Pełne: zawsze sprawdza cały dysk C:.
ru Полная: всегда проверяет весь диск C:.
zh 全盘：始终检查整个 C: 盘。
ja フル: 常に C: ドライブ全体を検査します。
@@ Di un percorso: scrivi o scegli in alto un disco, una cartella o un file e premi "Scansiona questo percorso".
en Of a path: type or choose a disk, folder or file at the top and press "Scan this path".
es De una ruta: escribe o elige arriba un disco, una carpeta o un archivo y pulsa "Analizar esta ruta".
fr D'un chemin : saisissez ou choisissez en haut un disque, un dossier ou un fichier, puis appuyez sur « Analyser ce chemin ».
de Ein Pfad: oben ein Laufwerk, einen Ordner oder eine Datei eingeben oder auswählen und auf „Diesen Pfad prüfen“ drücken.
pt De um caminho: digite ou escolha no alto um disco, uma pasta ou um arquivo e pressione "Verificar este caminho".
pl Wybrana ścieżka: wpisz lub wybierz u góry dysk, folder albo plik i naciśnij „Skanuj tę ścieżkę”.
ru По пути: введите или выберите вверху диск, папку или файл и нажмите «Проверить этот путь».
zh 指定路径：在上方输入或选择磁盘、文件夹或文件，然后点击“扫描此路径”。
ja パス指定: 上の欄にドライブ、フォルダー、ファイルを入力または選択して「このパスをスキャン」を押します。
@@ Sono sempre tutti attivi: non c'è niente da accendere.
en They are all always on: there is nothing to turn on.
es Están siempre todos activos: no hay nada que activar.
fr Ils sont tous toujours actifs : il n'y a rien à activer.
de Sie sind alle immer aktiv: Es gibt nichts einzuschalten.
pt Estão sempre todas ativas: não há nada para ligar.
pl Wszystkie są zawsze włączone: niczego nie trzeba włączać.
ru Все они всегда включены: включать ничего не нужно.
zh 全部始终开启，无需手动打开。
ja すべて常にオンです。オンにする操作は必要ありません。
@@ Programmi in pausa
en Programs paused
es Programas en pausa
fr Programmes en pause
de Programme angehalten
pt Programas em pausa
pl Programy wstrzymane
ru Программы приостановлены
zh 程序已暂停
ja プログラムを一時停止中
@@ La guardia documenti ha fermato un programma: clicca qui per decidere.
en Document guard stopped a program: click here to decide.
es El guardián de documentos ha detenido un programa: haz clic aquí para decidir.
fr La garde des documents a arrêté un programme : cliquez ici pour décider.
de Der Dokumentenwächter hat ein Programm angehalten: zum Entscheiden hier klicken.
pt A guarda de documentos parou um programa: clica aqui para decidir.
pl Strażnik dokumentów zatrzymał program: kliknij tutaj, aby zdecydować.
ru Охрана документов остановила программу: нажмите здесь, чтобы принять решение.
zh 文档守卫已暂停一个程序：点击这里决定如何处理。
ja ドキュメントガードがプログラムを停止しました。ここをクリックして対応を選んでください。
@@ Minaccia da isolare
en Threat to isolate
es Amenaza por aislar
fr Menace à isoler
de Bedrohung noch nicht isoliert
pt Ameaça por isolar
pl Zagrożenie do odizolowania
ru Угроза не изолирована
zh 威胁尚未隔离
ja 脅威が未隔離です
@@ Un file pericoloso è ancora al suo posto: riavvia il computer.
en A dangerous file is still in place: restart your computer.
es Un archivo peligroso sigue en su sitio: reinicia el equipo.
fr Un fichier dangereux est encore à sa place : redémarrez l'ordinateur.
de Eine gefährliche Datei liegt noch an ihrem Platz: Starten Sie den Computer neu.
pt Um ficheiro perigoso continua no lugar: reinicia o computador.
pl Niebezpieczny plik nadal jest na miejscu: uruchom ponownie komputer.
ru Опасный файл всё ещё на месте: перезагрузите компьютер.
zh 一个危险文件仍在原处：请重启电脑。
ja 危険なファイルがまだ残っています。パソコンを再起動してください。
@@ Il motore non parte
en The engine won't start
es El motor no arranca
fr Le moteur ne démarre pas
de Die Engine startet nicht
pt O motor não arranca
pl Silnik się nie uruchamia
ru Движок не запускается
zh 引擎无法启动
ja エンジンが起動しません
@@ Riavvia il computer; se continua, rilancia l'installazione.
en Restart your computer; if it keeps happening, run the setup again.
es Reinicia el equipo; si sigue pasando, vuelve a ejecutar la instalación.
fr Redémarrez l'ordinateur ; si cela continue, relancez l'installation.
de Starten Sie den Computer neu; wenn es so bleibt, führen Sie die Installation erneut aus.
pt Reinicia o computador; se continuar, volta a executar a instalação.
pl Uruchom ponownie komputer; jeśli to się powtarza, uruchom instalator jeszcze raz.
ru Перезагрузите компьютер; если это повторяется, запустите установку снова.
zh 请重启电脑；如果问题仍然存在，请重新运行安装程序。
ja パソコンを再起動してください。直らない場合はセットアップをもう一度実行してください。
@@ Firme del motore mancanti
en Engine signatures missing
es Faltan las firmas del motor
fr Signatures du moteur manquantes
de Signaturen der Engine fehlen
pt Faltam as assinaturas do motor
pl Brak sygnatur silnika
ru Нет сигнатур движка
zh 缺少引擎病毒库
ja エンジンの定義ファイルがありません
@@ Clicca qui per aggiornare.
en Click here to update.
es Haz clic aquí para actualizar.
fr Cliquez ici pour mettre à jour.
de Zum Aktualisieren hier klicken.
pt Clica aqui para atualizar.
pl Kliknij tutaj, aby zaktualizować.
ru Нажмите здесь, чтобы обновить.
zh 点击这里更新。
ja ここをクリックして更新してください。
@@ Protezione non aggiornata
en Protection out of date
es Protección desactualizada
fr Protection pas à jour
de Schutz veraltet
pt Proteção desatualizada
pl Ochrona nieaktualna
ru Защита устарела
zh 防护已过期
ja 保護が古くなっています
@@ Le firme non si aggiornano da più di una settimana: clicca qui per aggiornare.
en The signatures haven't updated for more than a week: click here to update.
es Las firmas llevan más de una semana sin actualizarse: haz clic aquí para actualizar.
fr Les signatures ne sont plus mises à jour depuis plus d'une semaine : cliquez ici pour mettre à jour.
de Die Signaturen wurden seit mehr als einer Woche nicht aktualisiert: zum Aktualisieren hier klicken.
pt As assinaturas não são atualizadas há mais de uma semana: clica aqui para atualizar.
pl Sygnatury nie były aktualizowane od ponad tygodnia: kliknij tutaj, aby zaktualizować.
ru Сигнатуры не обновлялись больше недели: нажмите здесь, чтобы обновить.
zh 病毒库超过一周没有更新：点击这里更新。
ja 定義ファイルが1週間以上更新されていません。ここをクリックして更新してください。
@@ L'icona vicino all'orologio dice come va. Verde: è tutto a posto. Gialla: ci sono file sospetti da controllare o l'aggiornamento è in ritardo. Rossa: c'è un problema, per esempio il motore non funziona, una minaccia non è ancora isolata, la guardia documenti ha fermato un programma o le firme sono ferme da più di una settimana. Un clic apre la Home, che spiega cosa fare. Se l'icona non c'è, l'antivirus è spento.
en The icon next to the clock shows how things are. Green: everything is fine. Yellow: there are suspicious files to check or the update is late. Red: there's a problem, for example the engine doesn't work, a threat isn't isolated yet, document guard has paused a program or the signatures haven't updated for more than a week. One click opens Home, which explains what to do. If the icon isn't there, the antivirus is off.
es El icono junto al reloj indica cómo va todo. Verde: todo está en orden. Amarillo: hay archivos sospechosos que revisar o la actualización va con retraso. Rojo: hay un problema, por ejemplo el motor no funciona, una amenaza aún no está aislada, el guardián de documentos ha detenido un programa o las firmas llevan más de una semana sin actualizarse. Un clic abre Inicio, que explica qué hacer. Si el icono no está, el antivirus está apagado.
fr L'icône près de l'horloge indique où vous en êtes. Verte : tout va bien. Jaune : il y a des fichiers suspects à vérifier ou la mise à jour a du retard. Rouge : il y a un problème, par exemple le moteur ne fonctionne pas, une menace n'est pas encore isolée, la garde des documents a arrêté un programme ou les signatures ne sont plus mises à jour depuis plus d'une semaine. Un clic ouvre l'Accueil, qui explique quoi faire. Si l'icône n'est pas là, l'antivirus est éteint.
de Das Symbol neben der Uhr zeigt den Zustand. Grün: Alles ist in Ordnung. Gelb: Es gibt verdächtige Dateien zu prüfen oder das Update ist überfällig. Rot: Es gibt ein Problem, zum Beispiel funktioniert die Engine nicht, eine Bedrohung ist noch nicht isoliert, der Dokumentenwächter hat ein Programm angehalten oder die Signaturen wurden seit mehr als einer Woche nicht aktualisiert. Ein Klick öffnet die Startseite, die erklärt, was zu tun ist. Fehlt das Symbol, ist das Antivirenprogramm aus.
pt O ícone junto ao relógio mostra como estão as coisas. Verde: está tudo bem. Amarelo: há ficheiros suspeitos para verificar ou a atualização está atrasada. Vermelho: há um problema, por exemplo o motor não funciona, uma ameaça ainda não está isolada, a guarda de documentos parou um programa ou as assinaturas não são atualizadas há mais de uma semana. Um clique abre o Início, que explica o que fazer. Se o ícone não estiver lá, o antivírus está desligado.
pl Ikona obok zegara pokazuje, jak się sprawy mają. Zielona: wszystko w porządku. Żółta: są podejrzane pliki do sprawdzenia lub aktualizacja się spóźnia. Czerwona: jest problem, na przykład silnik nie działa, zagrożenie nie jest jeszcze odizolowane, strażnik dokumentów wstrzymał program albo sygnatury nie były aktualizowane od ponad tygodnia. Jedno kliknięcie otwiera Start, który wyjaśnia, co zrobić. Jeśli ikony nie ma, antywirus jest wyłączony.
ru Значок рядом с часами показывает, как дела. Зелёный: всё в порядке. Жёлтый: есть подозрительные файлы для проверки или обновление запаздывает. Красный: есть проблема, например движок не работает, угроза ещё не изолирована, охрана документов приостановила программу или сигнатуры не обновлялись больше недели. Один щелчок открывает главную, где объясняется, что делать. Если значка нет, антивирус выключен.
zh 时钟旁边的图标显示当前状态。绿色：一切正常。黄色：有可疑文件需要检查，或更新延迟。红色：出现问题，例如引擎无法工作、威胁尚未隔离、文档守卫暂停了某个程序，或病毒库超过一周没有更新。单击即可打开主页，主页会说明该怎么做。如果图标不在，说明杀毒软件已关闭。
ja 時計の横のアイコンで状態がわかります。緑：問題ありません。黄：確認が必要な不審なファイルがあるか、更新が遅れています。赤：エンジンが動かない、脅威がまだ隔離されていない、ドキュメントガードがプログラムを一時停止した、定義ファイルが1週間以上更新されていないなどの問題があります。クリックするとホームが開き、対処方法が表示されます。アイコンがない場合、ウイルス対策は停止しています。
@@ non cancellare
en do not delete
es no borrar
fr ne pas supprimer
de nicht löschen
pt não apagar
pl nie usuwać
ru не удалять
zh 请勿删除
ja 削除しないで
@@ Guardia documenti: mette dei file esca nascosti in Documenti e Immagini, dentro una cartella «!Mio Antivirus - non cancellare» (sul Desktop non mette file esca), e nota i documenti rinominati a raffica, come fanno i virus che cifrano i file. Quando succede mette in pausa i programmi senza firma digitale che stanno scrivendo e ti chiede se chiuderli o riattivarli. Non ferma i programmi di Windows, dello Store o installati in Programmi, e un solo file esca cancellato o salvato di nuovo non fa scattare l'allarme. Interviene dopo i primi file toccati, non prima: per impedirlo del tutto accendi anche Strumenti, Protezione cartelle.
en Document guard: puts hidden decoy files in Documents and Pictures, inside a folder called “!Mio Antivirus - do not delete” (it puts no decoy files on the Desktop), and notices documents being renamed in bursts, as file-encrypting viruses do. When that happens it pauses the programs without a digital signature that are writing and asks you whether to close them or resume them. It doesn't stop programs that belong to Windows, come from the Store or are installed in Program Files, and a single decoy deleted or saved again doesn't raise the alarm. It steps in after the first files are touched, not before: to prevent that completely, also turn on Tools, Folder protection.
es Guardián de documentos: pone archivos señuelo ocultos en Documentos e Imágenes, dentro de una carpeta «!Mio Antivirus - no borrar» (no pone archivos señuelo en el Escritorio), y detecta documentos renombrados en ráfaga, como hacen los virus que cifran archivos. Cuando ocurre, pone en pausa los programas sin firma digital que están escribiendo y te pregunta si cerrarlos o reactivarlos. No detiene los programas de Windows, de la Store o instalados en Archivos de programa, y un solo señuelo borrado o guardado de nuevo no dispara la alarma. Actúa después de los primeros archivos tocados, no antes: para impedirlo del todo, activa también Herramientas, Protección de carpetas.
fr Garde des documents : elle place des fichiers leurres cachés dans Documents et Images, dans un dossier « !Mio Antivirus - ne pas supprimer » (aucun leurre sur le Bureau), et remarque les documents renommés en rafale, comme le font les virus qui chiffrent les fichiers. Quand cela arrive, elle met en pause les programmes sans signature numérique qui sont en train d'écrire et vous demande s'il faut les fermer ou les relancer. Elle n'arrête pas les programmes de Windows, du Store ou installés dans Program Files, et un seul leurre supprimé ou réenregistré ne déclenche pas l'alerte. Elle intervient après les premiers fichiers touchés, pas avant : pour l'empêcher complètement, activez aussi Outils, Protection des dossiers.
de Dokumentenwächter: legt versteckte Köderdateien in Dokumente und Bilder an, in einem Ordner „!Mio Antivirus - nicht löschen“ (auf den Desktop legt er keine Köderdateien), und bemerkt, wenn Dokumente reihenweise umbenannt werden, wie es Verschlüsselungsviren tun. Dann hält er die Programme ohne digitale Signatur an, die gerade schreiben, und fragt, ob sie geschlossen oder fortgesetzt werden sollen. Programme von Windows, aus dem Store oder unter Programme installiert hält er nicht an, und eine einzige gelöschte oder neu gespeicherte Köderdatei löst keinen Alarm aus. Er greift nach den ersten betroffenen Dateien ein, nicht vorher: Um das ganz zu verhindern, aktivieren Sie auch Werkzeuge, Ordnerschutz.
pt Guarda de documentos: coloca ficheiros isco ocultos em Documentos e Imagens, numa pasta «!Mio Antivirus - não apagar» (não coloca ficheiros isco no Ambiente de trabalho), e deteta documentos renomeados em série, como fazem os vírus que cifram ficheiros. Quando isso acontece, pausa os programas sem assinatura digital que estão a escrever e pergunta se os deves fechar ou retomar. Não para programas do Windows, da Store ou instalados em Programas, e um único isco apagado ou guardado de novo não dispara o alarme. Intervém depois dos primeiros ficheiros tocados, não antes: para o impedir por completo, ativa também Ferramentas, Proteção de pastas.
pl Strażnik dokumentów: umieszcza ukryte pliki-przynęty w Dokumentach i Obrazach, w folderze „!Mio Antivirus - nie usuwać” (na Pulpicie nie umieszcza plików-przynęt), oraz zauważa seryjne zmiany nazw dokumentów, jak robią wirusy szyfrujące pliki. Wtedy wstrzymuje programy bez podpisu cyfrowego, które właśnie zapisują, i pyta, czy je zamknąć, czy wznowić. Nie zatrzymuje programów Windows, ze Sklepu ani zainstalowanych w Program Files, a jedna usunięta lub ponownie zapisana przynęta nie wywołuje alarmu. Działa po pierwszych naruszonych plikach, nie przed nimi: aby temu całkowicie zapobiec, włącz też Narzędzia, Ochrona folderów.
ru Охрана документов: размещает скрытые файлы-приманки в Документах и Изображениях, в папке «!Mio Antivirus - не удалять» (на Рабочий стол приманки не кладёт), и замечает массовое переименование документов, как делают вирусы-шифровальщики. В этом случае она приостанавливает программы без цифровой подписи, которые что-то записывают, и спрашивает, закрыть их или возобновить. Она не останавливает программы Windows, из Store или установленные в Program Files, а одна удалённая или заново сохранённая приманка не вызывает тревогу. Она вмешивается после первых затронутых файлов, а не до: чтобы полностью это предотвратить, включите также Инструменты, Защита папок.
zh 文档守卫：在“文档”和“图片”中名为“!Mio Antivirus - 请勿删除”的文件夹里放置隐藏的诱饵文件（桌面上不放诱饵文件），并留意像加密病毒那样成批重命名文档的行为。发生这种情况时，它会暂停正在写入且没有数字签名的程序，并询问你是关闭还是恢复它们。它不会暂停 Windows 自带的、来自应用商店的或安装在 Program Files 中的程序，单个诱饵文件被删除或重新保存也不会触发警报。它在最初几个文件被改动之后才介入，而不是之前：如果要完全阻止，请同时打开“工具”中的“文件夹保护”。
ja ドキュメントガード：ドキュメントとピクチャの中の「!Mio Antivirus - 削除しないで」フォルダーに隠しおとりファイルを置き（デスクトップにはおとりファイルを置きません）、ファイル暗号化ウイルスのように文書が一斉に名前変更されるのを検知します。そのときは、書き込み中のデジタル署名のないプログラムを一時停止し、終了するか再開するかを尋ねます。Windows のプログラム、ストアのアプリ、Program Files にインストールされたプログラムは停止しません。また、おとりが1つ削除されたり保存し直されたりしただけでは警告しません。最初の数ファイルが変更された後に対応するもので、事前には防げません。完全に防ぐには、ツールの「フォルダー保護」もオンにしてください。
@@ Aggiornamento in corso...
en Updating...
es Actualizando...
fr Mise à jour en cours...
de Aktualisierung läuft...
pt Atualizando...
pl Trwa aktualizacja...
ru Идёт обновление...
zh 正在更新...
ja 更新しています...
@@ Aggiornamento in corso - tempo rimasto circa {0}
en Updating - about {0} left
es Actualizando - quedan unos {0}
fr Mise à jour en cours - temps restant environ {0}
de Aktualisierung läuft - noch etwa {0}
pt Atualizando - cerca de {0} restantes
pl Trwa aktualizacja - pozostało około {0}
ru Идёт обновление - осталось около {0}
zh 正在更新 - 大约还需 {0}
ja 更新しています - 残り約 {0}
@@ Nessuna connessione a internet: restano le definizioni precedenti. Riprova più tardi.
en No internet connection: the previous definitions stay. Try again later.
es Sin conexión a internet: se mantienen las definiciones anteriores. Inténtalo más tarde.
fr Pas de connexion internet : les définitions précédentes restent. Réessayez plus tard.
de Keine Internetverbindung: Die bisherigen Definitionen bleiben. Versuche es später erneut.
pt Sem conexão com a internet: as definições anteriores continuam. Tente novamente mais tarde.
pl Brak połączenia z internetem: pozostają poprzednie definicje. Spróbuj ponownie później.
ru Нет подключения к интернету: остаются прежние определения. Попробуйте позже.
zh 没有网络连接：保留之前的定义库。请稍后再试。
ja インターネットに接続できません：以前の定義ファイルを使います。後でもう一度お試しください。
@@ Una parte delle definizioni non è disponibile ora: restano quelle precedenti.
en Some of the definitions are not available right now: the previous ones stay.
es Una parte de las definiciones no está disponible ahora: se mantienen las anteriores.
fr Une partie des définitions n'est pas disponible pour le moment : les précédentes restent.
de Ein Teil der Definitionen ist gerade nicht verfügbar: Die bisherigen bleiben.
pt Uma parte das definições não está disponível agora: as anteriores continuam.
pl Część definicji jest teraz niedostępna: pozostają poprzednie.
ru Часть определений сейчас недоступна: остаются прежние.
zh 部分定义库暂时无法获取：保留之前的版本。
ja 定義ファイルの一部は現在取得できません：以前のものを使います。
@@ Firme del motore NON aggiornate: il server ha messo in pausa i download fino alle {0}. Non ci sono ancora: intanto il controllo usa le altre definizioni; riprovo da solo dopo.
en Engine signatures NOT updated: the server has paused downloads until {0}. There are none yet: meanwhile the check uses the other definitions; I will try again by myself later.
es Firmas del motor NO actualizadas: el servidor ha pausado las descargas hasta las {0}. Todavía no hay ninguna: mientras tanto el control usa las demás definiciones; lo reintentaré solo más tarde.
fr Signatures du moteur NON mises à jour : le serveur a suspendu les téléchargements jusqu'à {0}. Il n'y en a pas encore : en attendant, le contrôle utilise les autres définitions ; je réessaierai tout seul plus tard.
de Engine-Signaturen NICHT aktualisiert: Der Server pausiert die Downloads bis {0}. Noch sind keine da: Solange nutzt die Prüfung die anderen Definitionen; ich versuche es später selbst erneut.
pt Assinaturas do motor NÃO atualizadas: o servidor pausou os downloads até {0}. Ainda não há nenhuma: enquanto isso, a verificação usa as outras definições; vou tentar de novo sozinho mais tarde.
pl Sygnatury silnika NIE zostały zaktualizowane: serwer wstrzymał pobieranie do {0}. Nie ma jeszcze żadnych: w tym czasie kontrola korzysta z pozostałych definicji; później sam spróbuję ponownie.
ru Сигнатуры движка НЕ обновлены: сервер приостановил загрузки до {0}. Их пока нет: тем временем проверка использует остальные определения; позже я попробую снова сам.
zh 引擎特征库未更新：服务器已暂停下载，直到 {0}。目前还没有任何特征库：在此期间扫描使用其他定义库；稍后我会自行重试。
ja エンジンの署名は更新されていません：サーバーが {0} までダウンロードを停止しています。まだ署名がありません。その間は他の定義ファイルで確認します。後で自動的に再試行します。
@@ Minacce verificate dal creatore: {0} file messi in quarantena.
en Threats verified by the creator: {0} files moved to quarantine.
es Amenazas verificadas por el creador: {0} archivos puestos en cuarentena.
fr Menaces vérifiées par le créateur : {0} fichiers mis en quarantaine.
de Vom Entwickler bestätigte Bedrohungen: {0} Dateien in Quarantäne verschoben.
pt Ameaças verificadas pelo criador: {0} arquivos colocados em quarentena.
pl Zagrożenia potwierdzone przez twórcę: przeniesiono do kwarantanny pliki: {0}.
ru Угрозы, подтверждённые автором: {0} файлов помещено в карантин.
zh 作者确认的威胁：已将 {0} 个文件移入隔离区。
ja 作者が確認した脅威：{0} 件のファイルを隔離しました。
@@ Minaccia verificata
en Verified threat
es Amenaza verificada
fr Menace vérifiée
de Bestätigte Bedrohung
pt Ameaça verificada
pl Potwierdzone zagrożenie
ru Подтверждённая угроза
zh 已确认的威胁
ja 確認済みの脅威
@@ definizioni aggiornate
en definitions updated
es definiciones actualizadas
fr définitions mises à jour
de Definitionen aktualisiert
pt definições atualizadas
pl definicje zaktualizowane
ru определения обновлены
zh 定义库已更新
ja 定義ファイルを更新しました
@@ definizioni non aggiornate
en definitions not updated
es definiciones no actualizadas
fr définitions non mises à jour
de Definitionen nicht aktualisiert
pt definições não atualizadas
pl definicje niezaktualizowane
ru определения не обновлены
zh 定义库未更新
ja 定義ファイルは更新されていません
@@ Ultimo aggiornamento: {0}     Ultima scansione rapida: {1}     Minacce note: {2}
en Last update: {0}     Last quick scan: {1}     Known threats: {2}
es Última actualización: {0}     Último análisis rápido: {1}     Amenazas conocidas: {2}
fr Dernière mise à jour : {0}     Dernière analyse rapide : {1}     Menaces connues : {2}
de Letztes Update: {0}     Letzter Schnellscan: {1}     Bekannte Bedrohungen: {2}
pt Última atualização: {0}     Última verificação rápida: {1}     Ameaças conhecidas: {2}
pl Ostatnia aktualizacja: {0}     Ostatnie szybkie skanowanie: {1}     Znane zagrożenia: {2}
ru Последнее обновление: {0}     Последняя быстрая проверка: {1}     Известные угрозы: {2}
zh 上次更新：{0}     上次快速扫描：{1}     已知威胁：{2}
ja 最終更新: {0}     最後のクイックスキャン: {1}     既知の脅威: {2}
@@ Minacce note: {0}
en Known threats: {0}
es Amenazas conocidas: {0}
fr Menaces connues : {0}
de Bekannte Bedrohungen: {0}
pt Ameaças conhecidas: {0}
pl Znane zagrożenia: {0}
ru Известные угрозы: {0}
zh 已知威胁：{0}
ja 既知の脅威: {0}
@@ È tutto aggiornato: programma e definizioni (ultimo controllo {0}).
en Everything is up to date: program and definitions (last check {0}).
es Todo está actualizado: programa y definiciones (última comprobación {0}).
fr Tout est à jour : programme et définitions (dernière vérification {0}).
de Alles ist aktuell: Programm und Definitionen (letzte Prüfung {0}).
pt Está tudo atualizado: programa e definições (última verificação {0}).
pl Wszystko jest aktualne: program i definicje (ostatnie sprawdzenie {0}).
ru Всё обновлено: программа и определения (последняя проверка {0}).
zh 一切都是最新的：程序和定义库（上次检查 {0}）。
ja すべて最新です：プログラムと定義ファイル（最終確認 {0}）。
@@ I motori si caricano solo quando c'è qualcosa da controllare e poi si spengono. Ogni sei ore si cercano definizioni nuove e si installa solo ciò che è cambiato; se stai usando il computer aspetta una pausa, al massimo un giorno.
en The engines are loaded only when there is something to check and are then switched off. Every six hours it looks for new definitions and installs only what has changed; if you are using the computer it waits for a pause, at most one day.
es Los motores se cargan solo cuando hay algo que revisar y luego se apagan. Cada seis horas se buscan definiciones nuevas y se instala solo lo que ha cambiado; si estás usando el equipo, espera una pausa, como mucho un día.
fr Les moteurs ne sont chargés que lorsqu'il y a quelque chose à vérifier, puis s'arrêtent. Toutes les six heures, de nouvelles définitions sont recherchées et seul ce qui a changé est installé ; si vous utilisez l'ordinateur, il attend une pause, au maximum un jour.
de Die Engines werden nur geladen, wenn es etwas zu prüfen gibt, und danach beendet. Alle sechs Stunden wird nach neuen Definitionen gesucht und nur Geändertes installiert; benutzt du den Computer, wird auf eine Pause gewartet, höchstens einen Tag.
pt Os motores só são carregados quando há algo para verificar e depois são desligados. A cada seis horas procuram-se definições novas e instala-se apenas o que mudou; se você estiver usando o computador, ele espera uma pausa, no máximo um dia.
pl Silniki są ładowane tylko wtedy, gdy jest coś do sprawdzenia, a potem się wyłączają. Co sześć godzin szukane są nowe definicje i instalowane tylko to, co się zmieniło; jeśli korzystasz z komputera, program czeka na przerwę, najwyżej jeden dzień.
ru Движки загружаются только когда есть что проверять, а затем выключаются. Каждые шесть часов ищутся новые определения и устанавливается только то, что изменилось; если вы работаете за компьютером, программа ждёт паузы, но не дольше одного дня.
zh 只有在有内容需要检查时才加载引擎，之后即关闭。每六小时查找新的定义库，只安装有变化的部分；如果你正在使用电脑，会等到空闲时进行，最多等一天。
ja エンジンは確認するものがあるときだけ読み込まれ、その後停止します。6時間ごとに新しい定義ファイルを探し、変更されたものだけをインストールします。パソコンを使っている場合は手が空くのを待ちます（最長1日）。
@@ Minacce verificate: quando il creatore del programma controlla un file segnalato e lo trova dannoso, ne aggiunge l'impronta a un elenco firmato che il programma scarica da solo. Da quel momento quel file viene riconosciuto e messo in quarantena, anche se prima era solo tra i File sospetti.
en Verified threats: when the program's creator checks a reported file and finds it harmful, its fingerprint is added to a signed list that the program downloads by itself. From then on that file is recognised and moved to quarantine, even if until then it was only among the Suspicious files.
es Amenazas verificadas: cuando el creador del programa revisa un archivo señalado y lo encuentra dañino, añade su huella a una lista firmada que el programa descarga solo. A partir de entonces ese archivo se reconoce y se pone en cuarentena, aunque antes solo estuviera entre los Archivos sospechosos.
fr Menaces vérifiées : lorsque le créateur du programme examine un fichier signalé et le trouve dangereux, il ajoute son empreinte à une liste signée que le programme télécharge tout seul. À partir de ce moment, ce fichier est reconnu et mis en quarantaine, même s'il ne figurait jusque-là que parmi les Fichiers suspects.
de Bestätigte Bedrohungen: Wenn der Entwickler eine gemeldete Datei prüft und sie schädlich findet, kommt ihr Fingerabdruck auf eine signierte Liste, die das Programm selbst herunterlädt. Ab dann wird diese Datei erkannt und in Quarantäne verschoben, auch wenn sie bis dahin nur unter den verdächtigen Dateien stand.
pt Ameaças verificadas: quando o criador do programa examina um arquivo sinalizado e o considera nocivo, adiciona a impressão digital a uma lista assinada que o programa baixa sozinho. A partir daí esse arquivo é reconhecido e colocado em quarentena, mesmo que antes estivesse apenas entre os Arquivos suspeitos.
pl Potwierdzone zagrożenia: gdy twórca programu sprawdzi zgłoszony plik i uzna go za szkodliwy, dodaje jego odcisk do podpisanej listy, którą program sam pobiera. Od tej chwili plik jest rozpoznawany i przenoszony do kwarantanny, nawet jeśli wcześniej był tylko wśród Podejrzanych plików.
ru Подтверждённые угрозы: когда автор программы проверяет отмеченный файл и находит его вредоносным, его отпечаток добавляется в подписанный список, который программа скачивает сама. С этого момента такой файл распознаётся и помещается в карантин, даже если раньше он был только среди подозрительных файлов.
zh 已确认的威胁：当程序作者检查某个被报告的文件并确认其有害时，会把它的指纹加入一个带签名的列表，程序会自动下载。从那时起，该文件会被识别并移入隔离区，即使此前它只在“可疑文件”中。
ja 確認済みの脅威：プログラムの作者が報告されたファイルを調べて有害と判断すると、その指紋を署名付きの一覧に追加し、プログラムが自動的にダウンロードします。それ以降、そのファイルは認識されて隔離されます。それまで「不審なファイル」にあっただけの場合も同じです。
@@ Un solo aggiornamento, con una sola barra, porta sul computer tutte le definizioni, che arrivano da fonti pubbliche; quelle dei motori vengono provate prima di usarle. Quando lo apri, il programma si aggiorna se l'ultimo aggiornamento ha più di sei ore. Aprendo la scheda Aggiornamenti (o premendo Aggiorna) per prima cosa cerca una versione nuova del programma: se c'è, la installa, si riavvia e solo dopo aggiorna le definizioni. Se il server delle firme del motore mette in pausa i download, il programma lo dice, tiene quelle già scaricate e riprova più tardi da solo. In Cronologia, per ogni giorno, resta l'ultimo aggiornamento riuscito e l'eventuale ultimo non riuscito.
en A single update, with a single bar, brings all the definitions to the computer; they come from public sources, and those of the engines are tested before being used. When you open it, the program updates itself if the last update is more than six hours old. When you open the Updates tab (or press Update) it first looks for a new version of the program: if there is one, it installs it, restarts and only then updates the definitions. If the engine's signature server pauses downloads, the program says so, keeps the ones already downloaded and tries again later by itself. History keeps, for each day, the last successful update and the last failed one, if any.
es Una sola actualización, con una sola barra, trae al equipo todas las definiciones, que proceden de fuentes públicas; las de los motores se prueban antes de usarlas. Cuando lo abres, el programa se actualiza si la última actualización tiene más de seis horas. Al abrir la pestaña Actualizaciones (o al pulsar Actualizar), lo primero que hace es buscar una versión nueva del programa: si la hay, la instala, se reinicia y solo después actualiza las definiciones. Si el servidor de firmas del motor pausa las descargas, el programa lo dice, conserva las ya descargadas y vuelve a intentarlo más tarde por sí solo. En el Historial, para cada día, queda la última actualización correcta y la última fallida, si la hay.
fr Une seule mise à jour, avec une seule barre, apporte sur l'ordinateur toutes les définitions, issues de sources publiques ; celles des moteurs sont testées avant d'être utilisées. Quand vous l'ouvrez, le programme se met à jour si la dernière mise à jour date de plus de six heures. Quand vous ouvrez l'onglet Mises à jour (ou appuyez sur Mettre à jour), il cherche d'abord une nouvelle version du programme : s'il y en a une, il l'installe, redémarre et seulement ensuite met à jour les définitions. Si le serveur de signatures du moteur suspend les téléchargements, le programme le dit, garde celles déjà téléchargées et réessaie plus tard tout seul. L'Historique garde, pour chaque jour, la dernière mise à jour réussie et la dernière échouée, le cas échéant.
de Ein einziges Update mit einem einzigen Balken bringt alle Definitionen auf den Computer; sie stammen aus öffentlichen Quellen, und die der Engines werden vor der Verwendung getestet. Beim Öffnen aktualisiert sich das Programm, wenn das letzte Update älter als sechs Stunden ist. Öffnest du den Reiter Updates (oder drückst Aktualisieren), sucht es zuerst nach einer neuen Programmversion: Gibt es eine, installiert es sie, startet neu und aktualisiert erst danach die Definitionen. Pausiert der Signaturserver der Engine die Downloads, meldet das Programm das, behält die bereits geladenen und versucht es später von selbst erneut. Der Verlauf behält pro Tag das letzte erfolgreiche und gegebenenfalls das letzte fehlgeschlagene Update.
pt Uma única atualização, com uma única barra, traz para o computador todas as definições, que vêm de fontes públicas; as dos motores são testadas antes de serem usadas. Quando você o abre, o programa se atualiza se a última atualização tiver mais de seis horas. Ao abrir a aba Atualizações (ou ao clicar em Atualizar), primeiro ele procura uma nova versão do programa: se houver, instala, reinicia e só depois atualiza as definições. Se o servidor de assinaturas do motor pausar os downloads, o programa avisa, mantém as já baixadas e tenta de novo mais tarde sozinho. O Histórico guarda, para cada dia, a última atualização bem-sucedida e a última que falhou, se houver.
pl Jedna aktualizacja, z jednym paskiem, sprowadza na komputer wszystkie definicje; pochodzą z publicznych źródeł, a definicje silników są testowane przed użyciem. Po otwarciu program aktualizuje się, jeśli od ostatniej aktualizacji minęło ponad sześć godzin. Po otwarciu karty Aktualizacje (lub naciśnięciu Aktualizuj) najpierw szuka nowej wersji programu: jeśli jest, instaluje ją, uruchamia się ponownie i dopiero potem aktualizuje definicje. Jeśli serwer sygnatur silnika wstrzyma pobieranie, program to mówi, zachowuje już pobrane i sam próbuje ponownie później. Historia zachowuje dla każdego dnia ostatnią udaną aktualizację i ostatnią nieudaną, jeśli była.
ru Одно обновление с одной полосой доставляет на компьютер все определения; они берутся из открытых источников, а определения движков перед использованием проверяются. При открытии программа обновляется, если с последнего обновления прошло больше шести часов. Когда вы открываете вкладку «Обновления» (или нажимаете «Обновить»), сначала ищется новая версия программы: если она есть, программа устанавливает её, перезапускается и только потом обновляет определения. Если сервер сигнатур движка приостанавливает загрузки, программа сообщает об этом, сохраняет уже загруженные и позже пробует снова сама. В истории за каждый день остаются последнее успешное обновление и последнее неудачное, если было.
zh 只需一次更新、一个进度条，即可把所有定义库带到电脑上；它们来自公开来源，其中引擎的定义库在使用前会先经过测试。打开程序时，如果距上次更新超过六小时，程序会自动更新。打开“更新”选项卡（或点击“更新”）时，会先查找程序的新版本：如果有，就安装、重启，然后再更新定义库。如果引擎的特征库服务器暂停下载，程序会说明情况，保留已下载的内容，稍后自行重试。历史记录中每天保留最后一次成功的更新，以及最后一次失败的更新（如有）。
ja 1回の更新、1本のバーで、すべての定義ファイルがパソコンに届きます。定義ファイルは公開されている情報源から取得し、エンジンのものは使う前にテストします。プログラムを開いたとき、最後の更新から6時間以上たっていれば自動的に更新します。「更新」タブを開く（または「更新」ボタンを押す）と、まずプログラムの新しいバージョンを確認します。あればインストールして再起動し、その後で定義ファイルを更新します。エンジンの署名サーバーがダウンロードを停止した場合は、その旨を表示し、取得済みのものを保持して、後で自動的に再試行します。履歴には日ごとに最後に成功した更新と、あれば最後に失敗した更新が残ります。
@@ Rilevamenti segnalati in automatico: quando un file risulta sospetto o va in quarantena, o lo segni come sicuro, al creatore arriva una scheda con l'impronta del file, la dimensione, il nome (solo per programmi e librerie: degli altri file solo il tipo), il genere di cartella, il motore e il motivo, l'esito, la firma digitale e i nomi di prodotto e azienda scritti nel file. Il file non viene mai inviato, e nemmeno il percorso o il nome utente. Serve a correggere i falsi allarmi e a riconoscere nuove minacce.
en Automatically reported detections: when a file turns out to be suspicious or goes to quarantine, or you mark it as safe, the creator receives a card with the file's fingerprint, size, name (only for programs and libraries: for other files only the type), the kind of folder, the engine and the reason, the outcome, the digital signature and the product and company names written inside the file. The file is never sent, and neither are the path or the user name. It is used to fix false alarms and to recognise new threats.
es Detecciones enviadas automáticamente: cuando un archivo resulta sospechoso o va a cuarentena, o lo marcas como seguro, al creador le llega una ficha con la huella del archivo, el tamaño, el nombre (solo para programas y bibliotecas: de los demás archivos solo el tipo), el tipo de carpeta, el motor y el motivo, el resultado, la firma digital y los nombres de producto y empresa escritos en el archivo. El archivo nunca se envía, ni tampoco la ruta o el nombre de usuario. Sirve para corregir las falsas alarmas y reconocer amenazas nuevas.
fr Détections signalées automatiquement : quand un fichier se révèle suspect ou part en quarantaine, ou que vous le marquez comme sûr, le créateur reçoit une fiche avec l'empreinte du fichier, la taille, le nom (uniquement pour les programmes et les bibliothèques : pour les autres fichiers, seulement le type), le genre de dossier, le moteur et le motif, le résultat, la signature numérique et les noms de produit et d'entreprise inscrits dans le fichier. Le fichier n'est jamais envoyé, pas plus que le chemin ou le nom d'utilisateur. Cela sert à corriger les fausses alertes et à reconnaître de nouvelles menaces.
de Automatisch gemeldete Funde: Wenn eine Datei verdächtig ist oder in Quarantäne kommt oder du sie als sicher markierst, erhält der Entwickler eine Karte mit Fingerabdruck, Größe, Name der Datei (nur bei Programmen und Bibliotheken: sonst nur der Typ), Art des Ordners, Engine und Grund, Ergebnis, digitaler Signatur sowie Produkt- und Firmenname aus der Datei. Die Datei selbst wird nie gesendet, auch nicht Pfad oder Benutzername. Das dient dazu, Fehlalarme zu beheben und neue Bedrohungen zu erkennen.
pt Detecções enviadas automaticamente: quando um arquivo é considerado suspeito ou vai para a quarentena, ou quando você o marca como seguro, o criador recebe uma ficha com a impressão digital do arquivo, o tamanho, o nome (apenas para programas e bibliotecas: dos outros arquivos só o tipo), o tipo de pasta, o motor e o motivo, o resultado, a assinatura digital e os nomes de produto e empresa gravados no arquivo. O arquivo nunca é enviado, nem o caminho ou o nome de usuário. Serve para corrigir alarmes falsos e reconhecer novas ameaças.
pl Wykrycia zgłaszane automatycznie: gdy plik okaże się podejrzany lub trafi do kwarantanny albo oznaczysz go jako bezpieczny, twórca otrzymuje kartę z odciskiem pliku, rozmiarem, nazwą (tylko dla programów i bibliotek: dla innych plików tylko typ), rodzajem folderu, silnikiem i powodem, wynikiem, podpisem cyfrowym oraz nazwami produktu i firmy zapisanymi w pliku. Sam plik nigdy nie jest wysyłany, podobnie jak ścieżka czy nazwa użytkownika. Służy to poprawianiu fałszywych alarmów i rozpoznawaniu nowych zagrożeń.
ru Автоматические сообщения об обнаружениях: когда файл оказывается подозрительным или попадает в карантин, или вы отмечаете его как безопасный, автор получает карточку с отпечатком файла, размером, именем (только для программ и библиотек: для остальных файлов только тип), видом папки, движком и причиной, результатом, цифровой подписью и названиями продукта и компании, записанными в файле. Сам файл никогда не отправляется, как и путь или имя пользователя. Это нужно, чтобы исправлять ложные срабатывания и распознавать новые угрозы.
zh 自动报告的检测结果：当某个文件被判定为可疑或进入隔离区，或者你把它标记为安全时，作者会收到一张记录卡，包含文件指纹、大小、名称（仅程序和库文件；其他文件只记录类型）、文件夹类别、引擎和原因、处理结果、数字签名以及文件内写明的产品名和公司名。绝不会发送文件本身，也不会发送路径或用户名。用于修正误报和识别新的威胁。
ja 自動で報告される検出結果：ファイルが不審と判定されたり隔離されたりしたとき、または安全とマークしたとき、作者にはファイルの指紋、サイズ、名前（プログラムとライブラリのみ。その他のファイルは種類のみ）、フォルダーの種類、エンジンと理由、結果、デジタル署名、ファイルに書かれた製品名と会社名を記したカードが届きます。ファイル本体もパスもユーザー名も送信されることはありません。誤検出の修正と新しい脅威の認識に使われます。
@@ Per migliorarsi, risolvere i problemi e restare aggiornato, Mio Antivirus invia al creatore, senza il tuo nome e senza file: il registro una volta al giorno (senza i nomi dei tuoi documenti), l'impronta dei file sospetti e i dati del computer (sistema, processore, memoria, scheda video e programmi installati). Premi Accetto per attivare l'invio.
en To improve, fix problems and stay up to date, Mio Antivirus sends the creator, without your name and without any file: the log once a day (without the names of your documents), the fingerprint of suspicious files and the computer data (system, processor, memory, graphics card and installed programs). Press Accept to turn sending on.
es Para mejorar, resolver problemas y mantenerse actualizado, Mio Antivirus envía al creador, sin tu nombre y sin archivos: el registro una vez al día (sin los nombres de tus documentos), la huella de los archivos sospechosos y los datos del ordenador (sistema, procesador, memoria, tarjeta gráfica y programas instalados). Pulsa Aceptar para activar el envío.
fr Pour s'améliorer, résoudre les problèmes et rester à jour, Mio Antivirus envoie au créateur, sans votre nom et sans aucun fichier : le journal une fois par jour (sans les noms de vos documents), l'empreinte des fichiers suspects et les données de l'ordinateur (système, processeur, mémoire, carte graphique et programmes installés). Appuyez sur Accepter pour activer l'envoi.
de Um sich zu verbessern, Probleme zu lösen und aktuell zu bleiben, sendet Mio Antivirus dem Ersteller ohne deinen Namen und ohne Dateien: einmal am Tag das Protokoll (ohne die Namen deiner Dokumente), den Fingerabdruck verdächtiger Dateien und die Computerdaten (System, Prozessor, Arbeitsspeicher, Grafikkarte und installierte Programme). Drücke Akzeptieren, um das Senden einzuschalten.
pt Para melhorar, resolver problemas e manter-se atualizado, o Mio Antivirus envia ao criador, sem o seu nome e sem ficheiros: o registo uma vez por dia (sem os nomes dos seus documentos), a impressão dos ficheiros suspeitos e os dados do computador (sistema, processador, memória, placa gráfica e programas instalados). Prima Aceitar para ativar o envio.
pl Aby się ulepszać, rozwiązywać problemy i być na bieżąco, Mio Antivirus wysyła twórcy, bez Twojego imienia i bez żadnych plików: raz dziennie dziennik (bez nazw Twoich dokumentów), odcisk podejrzanych plików i dane komputera (system, procesor, pamięć, karta graficzna i zainstalowane programy). Naciśnij Akceptuję, aby włączyć wysyłanie.
ru Чтобы становиться лучше, исправлять проблемы и оставаться актуальным, Mio Antivirus отправляет создателю без вашего имени и без файлов: раз в день журнал (без названий ваших документов), отпечаток подозрительных файлов и данные компьютера (система, процессор, память, видеокарта и установленные программы). Нажмите «Принять», чтобы включить отправку.
zh 为了改进、解决问题并保持更新，Mio Antivirus 会在不带你的姓名、不发送任何文件的情况下向作者发送：每天一次的日志（不含你的文档名称）、可疑文件的指纹和电脑数据（系统、处理器、内存、显卡和已安装的程序）。点击“接受”即开启发送。
ja 改善し、問題を解決し、最新の状態を保つために、Mio Antivirus はお名前やファイルを含めずに次の内容を作者に送信します：1日1回のログ（ドキュメント名は含みません）、不審なファイルの指紋、パソコンの情報（システム、プロセッサー、メモリ、グラフィックボード、インストール済みのプログラム）。「同意する」を押すと送信が始まります。
@@ Accetto
en Accept
es Aceptar
fr Accepter
de Akzeptieren
pt Aceitar
pl Akceptuję
ru Принять
zh 接受
ja 同意する
@@ Insieme al tuo messaggio, al creatore del programma arrivano il registro e i dati del computer qui sotto, tramite un servizio online. Non parte nessun file, ma ci sono nomi di file e di programmi: dagli un'occhiata.
en Along with your message, the creator of the program receives the log and the computer data shown below, through an online service. No file is sent, but they contain names of files and programs: take a look.
es Junto con tu mensaje, el creador del programa recibe el registro y los datos del ordenador que ves abajo, a través de un servicio en línea. No se envía ningún archivo, pero contienen nombres de archivos y programas: échales un vistazo.
fr Avec votre message, le créateur du programme reçoit le journal et les données de l'ordinateur ci-dessous, via un service en ligne. Aucun fichier n'est envoyé, mais ils contiennent des noms de fichiers et de programmes : jetez-y un œil.
de Zusammen mit deiner Nachricht erhält der Ersteller des Programms über einen Online-Dienst das unten stehende Protokoll und die Computerdaten. Es wird keine Datei gesendet, aber sie enthalten Namen von Dateien und Programmen: Sieh sie dir an.
pt Juntamente com a sua mensagem, o criador do programa recebe o registo e os dados do computador abaixo, através de um serviço online. Nenhum ficheiro é enviado, mas contêm nomes de ficheiros e programas: dê uma vista de olhos.
pl Razem z Twoją wiadomością twórca programu otrzymuje przez usługę online poniższy dziennik i dane komputera. Żaden plik nie jest wysyłany, ale są w nich nazwy plików i programów: rzuć na nie okiem.
ru Вместе с вашим сообщением создатель программы получает через онлайн-сервис журнал и данные компьютера, показанные ниже. Файлы не отправляются, но в тексте есть названия файлов и программ: посмотрите на него.
zh 程序作者会通过在线服务收到你的消息以及下面的日志和电脑数据。不会发送任何文件，但其中包含文件和程序的名称：请看一下。
ja メッセージと一緒に、下に表示されるログとパソコンの情報がオンラインサービスを通じてプログラムの作者に送られます。ファイルは送信されませんが、ファイル名やプログラム名が含まれるのでご確認ください。
@@ Se qualcosa non va premi "Invia segnalazione": scrivi cosa è successo, controlla il testo che partirà e premi Invia. Il messaggio, il registro e i dati del computer arrivano al creatore del programma, che li usa per correggerlo. Dopo l'invio compare il grazie e la finestra si chiude da sola dopo dieci secondi.
en If something goes wrong press "Send report": write what happened, check the text that will be sent and press Send. The message, the log and the computer data reach the creator of the program, who uses them to fix it. After sending, a thank-you appears and the window closes by itself after ten seconds.
es Si algo va mal pulsa "Enviar informe": escribe qué ha pasado, revisa el texto que se enviará y pulsa Enviar. El mensaje, el registro y los datos del ordenador llegan al creador del programa, que los usa para corregirlo. Después del envío aparece el agradecimiento y la ventana se cierra sola a los diez segundos.
fr Si quelque chose ne va pas, appuyez sur « Envoyer un signalement » : écrivez ce qui s'est passé, vérifiez le texte qui sera envoyé et appuyez sur Envoyer. Le message, le journal et les données de l'ordinateur parviennent au créateur du programme, qui s'en sert pour le corriger. Après l'envoi, un remerciement apparaît et la fenêtre se ferme toute seule au bout de dix secondes.
de Wenn etwas nicht stimmt, drücke „Bericht senden“: Schreibe, was passiert ist, prüfe den Text, der gesendet wird, und drücke Senden. Nachricht, Protokoll und Computerdaten gehen an den Ersteller des Programms, der sie zur Korrektur nutzt. Nach dem Senden erscheint ein Dankeschön und das Fenster schließt sich nach zehn Sekunden von selbst.
pt Se algo correr mal prima "Enviar relatório": escreva o que aconteceu, verifique o texto que será enviado e prima Enviar. A mensagem, o registo e os dados do computador chegam ao criador do programa, que os usa para o corrigir. Depois do envio aparece o agradecimento e a janela fecha-se sozinha ao fim de dez segundos.
pl Jeśli coś jest nie tak, naciśnij „Wyślij zgłoszenie”: napisz, co się stało, sprawdź tekst, który zostanie wysłany, i naciśnij Wyślij. Wiadomość, dziennik i dane komputera trafiają do twórcy programu, który wykorzystuje je do jego poprawienia. Po wysłaniu pojawia się podziękowanie, a okno zamyka się samo po dziesięciu sekundach.
ru Если что-то не так, нажмите «Отправить отчёт»: напишите, что случилось, проверьте текст, который будет отправлен, и нажмите «Отправить». Сообщение, журнал и данные компьютера получает создатель программы и использует их, чтобы её исправить. После отправки появляется благодарность, и окно само закрывается через десять секунд.
zh 如果出现问题，请点击“发送报告”：写下发生了什么，检查将要发送的文字，然后点击发送。消息、日志和电脑数据会送达程序作者，用于修复问题。发送后会显示感谢信息，窗口在十秒后自动关闭。
ja 問題があるときは「レポートを送信」を押してください。何が起きたかを書き、送信される内容を確認して「送信」を押します。メッセージ、ログ、パソコンの情報はプログラムの作者に届き、修正に使われます。送信後はお礼が表示され、10秒後にウィンドウが自動的に閉じます。
@@ Dati del computer: con le segnalazioni arrivano il sistema, il processore, la memoria, la scheda video e l'elenco dei programmi installati con la versione. Niente nomi, numeri di serie o indirizzi.
en Computer data: the reports include the system, the processor, the memory, the graphics card and the list of installed programs with their version. No names, serial numbers or addresses.
es Datos del ordenador: con los informes llegan el sistema, el procesador, la memoria, la tarjeta gráfica y la lista de programas instalados con su versión. Sin nombres, números de serie ni direcciones.
fr Données de l'ordinateur : les signalements contiennent le système, le processeur, la mémoire, la carte graphique et la liste des programmes installés avec leur version. Aucun nom, numéro de série ni adresse.
de Computerdaten: Mit den Berichten kommen System, Prozessor, Arbeitsspeicher, Grafikkarte und die Liste der installierten Programme mit Version an. Keine Namen, Seriennummern oder Adressen.
pt Dados do computador: com os relatórios chegam o sistema, o processador, a memória, a placa gráfica e a lista dos programas instalados com a versão. Sem nomes, números de série ou endereços.
pl Dane komputera: wraz ze zgłoszeniami docierają system, procesor, pamięć, karta graficzna i lista zainstalowanych programów z wersjami. Bez nazwisk, numerów seryjnych i adresów.
ru Данные компьютера: вместе с отчётами приходят система, процессор, память, видеокарта и список установленных программ с версиями. Никаких имён, серийных номеров и адресов.
zh 电脑数据：报告中包含系统、处理器、内存、显卡以及已安装程序及其版本的列表。不含姓名、序列号或地址。
ja パソコンの情報：レポートには、システム、プロセッサー、メモリ、グラフィックボード、インストール済みプログラムとそのバージョンの一覧が含まれます。氏名、シリアル番号、住所などは含まれません。
@@ La prima volta un avviso nella Home lo spiega: finché non premi "Accetto" non parte niente; dopo, i due invii restano sempre attivi.
en The first time, a notice on the Home page explains it: until you press "Accept" nothing is sent; afterwards, both kinds of sending stay on.
es La primera vez un aviso en Inicio lo explica: hasta que no pulses "Aceptar" no se envía nada; después, los dos envíos quedan siempre activos.
fr La première fois, un avis sur la page d'accueil l'explique : tant que vous n'avez pas appuyé sur « Accepter », rien n'est envoyé ; ensuite, les deux envois restent toujours actifs.
de Beim ersten Mal erklärt es ein Hinweis auf der Startseite: Bevor du auf „Akzeptieren“ drückst, wird nichts gesendet; danach bleiben beide Sendungen immer aktiv.
pt Da primeira vez, um aviso na página inicial explica-o: enquanto não premir "Aceitar" nada é enviado; depois, os dois envios ficam sempre ativos.
pl Za pierwszym razem wyjaśnia to informacja na stronie głównej: dopóki nie naciśniesz „Akceptuję”, nic nie jest wysyłane; potem oba rodzaje wysyłania pozostają zawsze włączone.
ru В первый раз об этом расскажет уведомление на главной странице: пока вы не нажмёте «Принять», ничего не отправляется; после этого обе отправки всегда включены.
zh 首次使用时，主页上的提示会说明：在你点击“接受”之前不会发送任何内容；之后两种发送始终开启。
ja 初回はホームの通知で説明されます。「同意する」を押すまでは何も送信されません。押した後は、2種類の送信が常に有効になります。
@@ Gli aggiornamenti vengono solo scaricati. Per riconoscere i file legittimi, l'impronta (non il file) dei soli file sospetti o analizzati può essere controllata in rete. Nessun file viene inviato. Cronologia, quarantena e impostazioni restano sul computer. Il registro e i dati del computer escono se invii tu una segnalazione e, dopo che hai premuto "Accetto", una volta al giorno (senza i nomi dei documenti), insieme alle schede dei rilevamenti descritte in Registro e segnalazioni. Tutto passa da un servizio online.
en Updates are only downloaded. To recognise legitimate files, the fingerprint (not the file) of suspicious or analysed files only may be checked online. No file is sent. History, quarantine and settings stay on the computer. The log and the computer data leave the computer if you send a report and, after you have pressed "Accept", once a day (without the names of documents), together with the detection records described in Log and reports. Everything goes through an online service.
es Las actualizaciones solo se descargan. Para reconocer los archivos legítimos, la huella (no el archivo) únicamente de los archivos sospechosos o analizados puede comprobarse en internet. No se envía ningún archivo. El historial, la cuarentena y los ajustes permanecen en el ordenador. El registro y los datos del ordenador salen de él si envías un informe y, después de pulsar "Aceptar", una vez al día (sin los nombres de los documentos), junto con las fichas de las detecciones descritas en Registro e informes. Todo pasa por un servicio en línea.
fr Les mises à jour sont seulement téléchargées. Pour reconnaître les fichiers légitimes, l'empreinte (pas le fichier) des seuls fichiers suspects ou analysés peut être vérifiée en ligne. Aucun fichier n'est envoyé. L'historique, la quarantaine et les réglages restent sur l'ordinateur. Le journal et les données de l'ordinateur le quittent si vous envoyez un signalement et, après avoir appuyé sur « Accepter », une fois par jour (sans les noms des documents), avec les fiches des détections décrites dans Journal et signalements. Tout passe par un service en ligne.
de Updates werden nur heruntergeladen. Um unbedenkliche Dateien zu erkennen, kann allein der Fingerabdruck (nicht die Datei) verdächtiger oder untersuchter Dateien online geprüft werden. Es wird keine Datei gesendet. Verlauf, Quarantäne und Einstellungen bleiben auf dem Computer. Protokoll und Computerdaten verlassen den Computer, wenn du einen Bericht sendest und, nachdem du auf „Akzeptieren“ gedrückt hast, einmal am Tag (ohne die Namen der Dokumente), zusammen mit den Fundmeldungen, die unter Protokoll und Berichte beschrieben sind. Alles läuft über einen Online-Dienst.
pt As atualizações são apenas descarregadas. Para reconhecer os ficheiros legítimos, a impressão (não o ficheiro) apenas dos ficheiros suspeitos ou analisados pode ser verificada na Internet. Nenhum ficheiro é enviado. O histórico, a quarentena e as definições ficam no computador. O registo e os dados do computador saem dele se enviar um relatório e, depois de premir "Aceitar", uma vez por dia (sem os nomes dos documentos), juntamente com as fichas das deteções descritas em Registo e relatórios. Tudo passa por um serviço online.
pl Aktualizacje są tylko pobierane. Aby rozpoznać bezpieczne pliki, można sprawdzić w sieci wyłącznie odcisk (nie plik) plików podejrzanych lub analizowanych. Żaden plik nie jest wysyłany. Historia, kwarantanna i ustawienia pozostają na komputerze. Dziennik i dane komputera opuszczają go, gdy wysyłasz zgłoszenie, a po naciśnięciu „Akceptuję” także raz dziennie (bez nazw dokumentów), razem z kartami wykryć opisanymi w części Dziennik i zgłoszenia. Wszystko przechodzi przez usługę online.
ru Обновления только загружаются. Чтобы узнавать безопасные файлы, в сети может проверяться только отпечаток (не сам файл) подозрительных или проанализированных файлов. Ни один файл не отправляется. История, карантин и настройки остаются на компьютере. Журнал и данные компьютера покидают его, если вы отправляете отчёт и, после нажатия «Принять», раз в день (без названий документов), вместе с карточками обнаружений, описанными в разделе «Журнал и отчёты». Всё проходит через онлайн-сервис.
zh 更新只进行下载。为识别正常文件，仅可疑或已分析文件的指纹（而非文件本身）可能会在线查询。不会发送任何文件。历史记录、隔离区和设置保留在电脑上。日志和电脑数据仅在你发送报告时，以及在你点击“接受”后每天一次（不含文档名称）离开电脑，同时发送“日志与报告”中所述的检测记录。所有内容都通过在线服务传输。
ja 更新はダウンロードのみです。正常なファイルを見分けるために、不審なファイルや解析したファイルの指紋（ファイル本体ではありません）だけをオンラインで照合することがあります。ファイルは送信されません。履歴、隔離、設定はパソコンに残ります。ログとパソコンの情報は、レポートを送信したとき、および「同意する」を押した後は1日1回（ドキュメント名を除く）、「ログとレポート」で説明している検出記録とともに送信されます。すべてオンラインサービスを経由します。
@@ file di sistema
en system file
es archivo del sistema
fr fichier système
de Systemdatei
pt arquivo do sistema
pl plik systemowy
ru системный файл
zh 系统文件
ja システムファイル
@@ Scansione completa (tutto il computer)
en Full scan (whole computer)
es Análisis completo (todo el equipo)
fr Analyse complète (tout l'ordinateur)
de Vollständiger Scan (ganzer Computer)
pt Verificação completa (computador inteiro)
pl Pełne skanowanie (cały komputer)
ru Полная проверка (весь компьютер)
zh 全盘扫描（整台电脑）
ja フルスキャン（コンピューター全体）
@@ La scansione rapida controlla Download, Desktop, cartelle temporanee, avvio automatico e programmi in esecuzione.
en Quick scan checks Downloads, Desktop, temporary folders, startup items and running programs.
es El análisis rápido revisa Descargas, Escritorio, carpetas temporales, inicio automático y programas en ejecución.
fr L'analyse rapide vérifie Téléchargements, Bureau, dossiers temporaires, démarrage automatique et programmes en cours.
de Der Schnellscan prüft Downloads, Desktop, temporäre Ordner, Autostart und laufende Programme.
pt A verificação rápida analisa Downloads, Área de trabalho, pastas temporárias, inicialização automática e programas em execução.
pl Szybkie skanowanie sprawdza Pobrane, Pulpit, foldery tymczasowe, autostart i uruchomione programy.
ru Быстрая проверка смотрит Загрузки, рабочий стол, временные папки, автозагрузку и запущенные программы.
zh 快速扫描会检查下载文件夹、桌面、临时文件夹、开机自启项和正在运行的程序。
ja クイックスキャンは、ダウンロード、デスクトップ、一時フォルダー、自動起動、実行中のプログラムを確認します。
@@ {0}: e' un file di sistema, non lo tocco
en {0}: it is a system file, I will not touch it
es {0}: es un archivo del sistema, no lo toco
fr {0} : c'est un fichier système, je n'y touche pas
de {0}: eine Systemdatei, die fasse ich nicht an
pt {0}: é um arquivo do sistema, não vou mexer
pl {0}: to plik systemowy, nie ruszam go
ru {0}: это системный файл, я его не трогаю
zh {0}：这是系统文件，不做处理
ja {0}: システムファイルのため操作しません
@@ {0} non si avviera' piu' da solo.
en {0} will no longer start by itself.
es {0} ya no arrancará solo.
fr {0} ne démarrera plus tout seul.
de {0} startet nicht mehr von selbst.
pt {0} não vai mais iniciar sozinho.
pl {0} nie będzie już uruchamiać się samoczynnie.
ru {0} больше не будет запускаться само.
zh {0} 将不再自动运行。
ja {0} は今後自動で起動しません。
@@ {0} si è aggiunto ai programmi che si avviano da soli. Se non lo volevi: Mio Antivirus, Strumenti, Programmi all'avvio.
en {0} added itself to the programs that start on their own. If you didn't want it: Mio Antivirus, Tools, Startup programs.
es {0} se ha añadido a los programas que arrancan solos. Si no lo querías: Mio Antivirus, Herramientas, Programas de inicio.
fr {0} s'est ajouté aux programmes qui démarrent tout seuls. Si vous ne le vouliez pas : Mio Antivirus, Outils, Programmes au démarrage.
de {0} hat sich bei den Programmen eingetragen, die von selbst starten. Wenn du das nicht wolltest: Mio Antivirus, Werkzeuge, Autostart-Programme.
pt {0} se adicionou aos programas que iniciam sozinhos. Se você não queria: Mio Antivirus, Ferramentas, Programas de inicialização.
pl {0} dopisał się do programów uruchamiających się samoczynnie. Jeśli tego nie chciałeś: Mio Antivirus, Narzędzia, Programy startowe.
ru {0} добавилось в программы, запускающиеся сами. Если вы этого не хотели: Mio Antivirus, Инструменты, Автозагрузка.
zh {0} 把自己加入了自动运行的程序。如果这不是你想要的：打开 Mio Antivirus，在“工具”中选择“启动项”。
ja {0} が自動で起動するプログラムに追加されました。心当たりがない場合は、Mio Antivirus の「ツール」→「スタートアップ」を確認してください。
@@ Si è aggiunto ai programmi che si avviano da soli:\n\n{0}\n{1}\n\nNon è un programma di sistema né installato. Se non sai che cos'è, disattivalo.
en Added to the programs that start on their own:\n\n{0}\n{1}\n\nIt is not a system or installed program. If you don't know what it is, turn it off.
es Se ha añadido a los programas que arrancan solos:\n\n{0}\n{1}\n\nNo es un programa del sistema ni instalado. Si no sabes qué es, desactívalo.
fr Ajouté aux programmes qui démarrent tout seuls :\n\n{0}\n{1}\n\nCe n'est ni un programme du système ni un programme installé. Si vous ne savez pas ce que c'est, désactivez-le.
de Neu bei den Programmen, die von selbst starten:\n\n{0}\n{1}\n\nEs ist weder ein Systemprogramm noch installiert. Wenn du nicht weißt, was es ist, deaktiviere es.
pt Foi adicionado aos programas que iniciam sozinhos:\n\n{0}\n{1}\n\nNão é um programa do sistema nem instalado. Se você não sabe o que é, desative.
pl Dodano do programów uruchamiających się samoczynnie:\n\n{0}\n{1}\n\nTo nie jest program systemowy ani zainstalowany. Jeśli nie wiesz, co to jest, wyłącz go.
ru В программы, запускающиеся сами, добавлено:\n\n{0}\n{1}\n\nЭто не системная и не установленная программа. Если вы не знаете, что это, отключите её.
zh 已加入自动运行的程序：\n\n{0}\n{1}\n\n它既不是系统程序，也不是已安装的程序。如果你不知道它是什么，请停用它。
ja 自動で起動するプログラムに追加されました：\n\n{0}\n{1}\n\nシステムのプログラムでもインストール済みのプログラムでもありません。何かわからない場合は無効にしてください。
@@ Programmi che si avviano da soli. Controlla quelli che non riconosci.
en Programs that start by themselves. Check the ones you don't recognise.
es Programas que arrancan solos. Revisa los que no reconozcas.
fr Programmes qui démarrent tout seuls. Vérifiez ceux que vous ne reconnaissez pas.
de Programme, die von selbst starten. Prüfe die, die du nicht kennst.
pt Programas que iniciam sozinhos. Verifique os que você não reconhece.
pl Programy uruchamiające się samoczynnie. Sprawdź te, których nie rozpoznajesz.
ru Программы, запускающиеся сами. Проверьте те, что вам незнакомы.
zh 自动运行的程序。请检查你不认识的那些。
ja 自動で起動するプログラムです。見覚えのないものを確認してください。
@@ Programmi in esecuzione (in cima quelli non di sistema).
en Running programs (non-system ones at the top).
es Programas en ejecución (arriba los que no son del sistema).
fr Programmes en cours (en haut ceux qui ne font pas partie du système).
de Laufende Programme (oben die, die nicht zum System gehören).
pt Programas em execução (no topo os que não são do sistema).
pl Uruchomione programy (na górze te spoza systemu).
ru Запущенные программы (сверху — не относящиеся к системе).
zh 正在运行的程序（非系统程序排在最前）。
ja 実行中のプログラム（システム以外のものが上に表示されます）。
@@ {0} connessioni attive (in cima quelle di programmi non di sistema).
en Active connections: {0} (those of non-system programs are at the top).
es Conexiones activas: {0} (arriba, las de programas que no son del sistema).
fr Connexions actives : {0} (en haut, celles des programmes hors système).
de Aktive Verbindungen: {0} (oben die von Programmen, die nicht zum System gehören).
pt Conexões ativas: {0} (no topo, as de programas que não são do sistema).
pl Aktywne połączenia: {0} (na górze te od programów spoza systemu).
ru Активных подключений: {0} (сверху — от несистемных программ).
zh {0} 个活动连接（非系统程序的连接排在最前）。
ja アクティブな接続 {0} 件（システム以外のプログラムの接続が上に表示されます）。
@@ Hai collegato l'unità {0}. Per controllarla apri Mio Antivirus e premi Scegli cartella.
en You connected drive {0}. To check it, open Mio Antivirus and press Choose folder.
es Has conectado la unidad {0}. Para revisarla abre Mio Antivirus y pulsa Elegir carpeta.
fr Vous avez branché le lecteur {0}. Pour le vérifier, ouvrez Mio Antivirus et appuyez sur Choisir un dossier.
de Du hast das Laufwerk {0} angeschlossen. Um es zu prüfen, öffne Mio Antivirus und drücke Ordner wählen.
pt Você conectou a unidade {0}. Para verificá-la, abra o Mio Antivirus e clique em Escolher pasta.
pl Podłączono dysk {0}. Aby go sprawdzić, otwórz Mio Antivirus i naciśnij Wybierz folder.
ru Вы подключили диск {0}. Чтобы проверить его, откройте Mio Antivirus и нажмите «Выбрать папку».
zh 你连接了磁盘 {0}。要检查它，请打开 Mio Antivirus 并点击“选择文件夹”。
ja ドライブ {0} が接続されました。確認するには Mio Antivirus を開き、「フォルダーを選択」を押してください。
@@ Scansione rapida settimanale avviata. Per fermarla: menu dell'icona, Ferma scansione.
en Weekly quick scan started. To stop it: icon menu, Stop scan.
es Análisis rápido semanal iniciado. Para detenerlo: menú del icono, Detener análisis.
fr Analyse rapide hebdomadaire lancée. Pour l'arrêter : menu de l'icône, Arrêter l'analyse.
de Wöchentlicher Schnellscan gestartet. Zum Stoppen: Menü des Symbols, Scan stoppen.
pt Verificação rápida semanal iniciada. Para pará-la: menu do ícone, Parar verificação.
pl Rozpoczęto cotygodniowe szybkie skanowanie. Aby je zatrzymać: menu ikony, Zatrzymaj skanowanie.
ru Запущена еженедельная быстрая проверка. Чтобы остановить: меню значка, «Остановить проверку».
zh 每周快速扫描已开始。要停止：图标菜单中的“停止扫描”。
ja 週1回のクイックスキャンを開始しました。停止するには：アイコンのメニューの「スキャンを停止」。
@@ La protezione resta attiva. Per riaprire la finestra apri di nuovo Mio Antivirus.
en Protection stays on. To reopen the window, open Mio Antivirus again.
es La protección sigue activa. Para volver a abrir la ventana, abre Mio Antivirus de nuevo.
fr La protection reste active. Pour rouvrir la fenêtre, ouvrez à nouveau Mio Antivirus.
de Der Schutz bleibt aktiv. Um das Fenster wieder zu öffnen, öffne Mio Antivirus erneut.
pt A proteção continua ativa. Para reabrir a janela, abra o Mio Antivirus novamente.
pl Ochrona pozostaje włączona. Aby ponownie otworzyć okno, otwórz Mio Antivirus jeszcze raz.
ru Защита остаётся включённой. Чтобы снова открыть окно, запустите Mio Antivirus ещё раз.
zh 防护仍然开启。要重新打开窗口，请再次打开 Mio Antivirus。
ja 保護は有効のままです。ウィンドウを開き直すには、もう一度 Mio Antivirus を開いてください。
@@ Guardia documenti: qualcosa sta cambiando i tuoi file. Se non sei stato tu, fai una scansione.
en Document guard: something is changing your files. If it wasn't you, run a scan.
es Guardián de documentos: algo está modificando tus archivos. Si no has sido tú, haz un análisis.
fr Garde des documents : quelque chose est en train de modifier vos fichiers. Si ce n'est pas vous, lancez une analyse.
de Dokumentenwächter: Etwas verändert deine Dateien. Warst du das nicht, führe einen Scan durch.
pt Guarda de documentos: algo está alterando seus arquivos. Se não foi você, faça uma verificação.
pl Strażnik dokumentów: coś zmienia twoje pliki. Jeśli to nie ty, uruchom skanowanie.
ru Охрана документов: что-то изменяет ваши файлы. Если это не вы, запустите проверку.
zh 文档守卫：有东西正在修改你的文件。如果不是你本人操作，请进行一次扫描。
ja ドキュメントガード：何かがあなたのファイルを変更しています。心当たりがない場合はスキャンしてください。
@@ Le firme del motore non ci sono ancora: le sta scaricando il sistema, riprova tra poco.
en The engine signatures aren't there yet: the system is downloading them, try again shortly.
es Las firmas del motor aún no están: las está descargando el sistema, vuelve a intentarlo en un rato.
fr Les signatures du moteur ne sont pas encore là : le système les télécharge, réessayez dans un moment.
de Die Signaturen der Engine sind noch nicht da: Das System lädt sie gerade herunter, versuch es gleich noch einmal.
pt As assinaturas do motor ainda não chegaram: o sistema está baixando, tente de novo daqui a pouco.
pl Sygnatur silnika jeszcze nie ma: system właśnie je pobiera, spróbuj za chwilę.
ru Сигнатур движка ещё нет: система их загружает, попробуйте чуть позже.
zh 引擎的特征库还没到：系统正在下载，请稍后再试。
ja エンジンの定義ファイルはまだありません。システムがダウンロード中です。しばらくしてからもう一度お試しください。
@@ non disponibile a 32 bit
en not available on 32-bit
es no disponible en 32 bits
fr non disponible en 32 bits
de auf 32 Bit nicht verfügbar
pt não disponível em 32 bits
pl niedostępny w systemie 32-bitowym
ru недоступен на 32-разрядной системе
zh 32 位系统上不可用
ja 32ビットでは利用できません
@@ Aggiornamenti automatici
en Automatic updates
es Actualizaciones automáticas
fr Mises à jour automatiques
de Automatische Updates
pt Atualizações automáticas
pl Aktualizacje automatyczne
ru Автоматические обновления
zh 自动更新
ja 自動更新
@@ attivi
en on
es activadas
fr activées
de eingeschaltet
pt ativadas
pl włączone
ru включены
zh 已开启
ja 有効
@@ disattivati
en off
es desactivadas
fr désactivées
de ausgeschaltet
pt desativadas
pl wyłączone
ru отключены
zh 已关闭
ja 無効
@@ Cifratura del disco
en Disk encryption
es Cifrado del disco
fr Chiffrement du disque
de Festplattenverschlüsselung
pt Criptografia do disco
pl Szyfrowanie dysku
ru Шифрование диска
zh 磁盘加密
ja ディスクの暗号化
@@ non attiva
en not active
es no activo
fr non actif
de nicht aktiv
pt não ativa
pl nieaktywne
ru не включено
zh 未启用
ja 無効です
@@ Controllo delle applicazioni
en App control
es Control de aplicaciones
fr Contrôle des applications
de Programmkontrolle
pt Controle de aplicativos
pl Kontrola aplikacji
ru Контроль приложений
zh 应用程序控制
ja アプリの実行制御
@@ Protezione dei file di sistema
en System file protection
es Protección de los archivos del sistema
fr Protection des fichiers système
de Schutz der Systemdateien
pt Proteção dos arquivos do sistema
pl Ochrona plików systemowych
ru Защита системных файлов
zh 系统文件保护
ja システムファイルの保護
@@ Lavora con tre motori: il primo confronta i file con le firme di virus noti, il secondo con regole che riconoscono le famiglie di virus da come sono costruiti, il terzo è un'intelligenza artificiale che giudica anche programmi per Windows mai visti. In più confronta ogni programma con gli elenchi di impronte delle minacce.
en It works with three engines: the first compares files with the signatures of known viruses, the second uses rules that recognise virus families by how they are built, the third is an artificial intelligence that also judges Windows programs never seen before. It also compares every program with the lists of threat fingerprints.
es Trabaja con tres motores: el primero compara los archivos con las firmas de virus conocidos, el segundo usa reglas que reconocen familias de virus por cómo están construidos, el tercero es una inteligencia artificial que juzga también programas de Windows nunca vistos. Además compara cada programa con las listas de huellas de amenazas.
fr Il travaille avec trois moteurs : le premier compare les fichiers aux signatures de virus connus, le deuxième utilise des règles qui reconnaissent les familles de virus à leur construction, le troisième est une intelligence artificielle qui juge aussi des programmes Windows jamais vus. Il compare en outre chaque programme aux listes d'empreintes de menaces.
de Es arbeitet mit drei Engines: Die erste vergleicht Dateien mit den Signaturen bekannter Viren, die zweite nutzt Regeln, die Virenfamilien an ihrem Aufbau erkennen, die dritte ist eine künstliche Intelligenz, die auch nie gesehene Windows-Programme beurteilt. Außerdem vergleicht es jedes Programm mit den Listen der Bedrohungs-Fingerabdrücke.
pt Trabalha com três motores: o primeiro compara os arquivos com as assinaturas de vírus conhecidos, o segundo usa regras que reconhecem famílias de vírus pela forma como são construídos, o terceiro é uma inteligência artificial que julga também programas do Windows nunca vistos. Além disso, compara cada programa com as listas de impressões de ameaças.
pl Działa z trzema silnikami: pierwszy porównuje pliki z sygnaturami znanych wirusów, drugi używa reguł rozpoznających rodziny wirusów po budowie, trzeci to sztuczna inteligencja, która ocenia także nigdy wcześniej niewidziane programy dla Windows. Ponadto porównuje każdy program z listami odcisków zagrożeń.
ru Работает с тремя движками: первый сравнивает файлы с сигнатурами известных вирусов, второй использует правила, распознающие семейства вирусов по их устройству, третий — искусственный интеллект, который оценивает и никогда не виденные программы для Windows. Кроме того, каждая программа сравнивается со списками отпечатков угроз.
zh 它使用三个引擎：第一个将文件与已知病毒的特征进行比对，第二个用规则按构造方式识别病毒家族，第三个是人工智能，对从未见过的 Windows 程序也能作出判断。此外，它还会将每个程序与威胁指纹列表进行比对。
ja 3つのエンジンで動作します。1つ目は既知のウイルスの定義とファイルを照合し、2つ目は作られ方からウイルスの系統を見分けるルールを使い、3つ目は見たことのない Windows のプログラムも判定する人工知能です。さらに、すべてのプログラムを脅威の指紋リストと照合します。
@@ Completa: controlla sempre tutto il computer.
en Full: always checks the whole computer.
es Completo: revisa siempre todo el equipo.
fr Complète : vérifie toujours tout l'ordinateur.
de Vollständig: prüft immer den ganzen Computer.
pt Completa: verifica sempre o computador inteiro.
pl Pełne: zawsze sprawdza cały komputer.
ru Полная: всегда проверяет весь компьютер.
zh 全盘：始终检查整台电脑。
ja フル：常にコンピューター全体を確認します。
@@ Terzo motore (intelligenza artificiale): guarda solo i programmi fatti per Windows (.exe, .dll), che possono arrivare con un download o una chiavetta. Non è una certezza e può sbagliare: quello che trova va in File sospetti, mai in quarantena da solo. Lavora tutto sul tuo computer, nessun file viene inviato.
en Third engine (artificial intelligence): it only looks at programs made for Windows (.exe, .dll), which can arrive with a download or a USB stick. It is not a certainty and can be wrong: what it finds goes to Suspicious files, never into quarantine on its own. Everything runs on your computer, no file is sent.
es Tercer motor (inteligencia artificial): solo mira los programas hechos para Windows (.exe, .dll), que pueden llegar con una descarga o una memoria USB. No es una certeza y puede equivocarse: lo que encuentra va a Archivos sospechosos, nunca a cuarentena por sí solo. Todo funciona en tu equipo, no se envía ningún archivo.
fr Troisième moteur (intelligence artificielle) : il ne regarde que les programmes faits pour Windows (.exe, .dll), qui peuvent arriver avec un téléchargement ou une clé USB. Ce n'est pas une certitude et il peut se tromper : ce qu'il trouve va dans Fichiers suspects, jamais en quarantaine tout seul. Tout se fait sur votre ordinateur, aucun fichier n'est envoyé.
de Dritte Engine (künstliche Intelligenz): Sie prüft nur Programme für Windows (.exe, .dll), die mit einem Download oder einem USB-Stick ankommen können. Sie ist keine Gewissheit und kann sich irren: Was sie findet, kommt zu den verdächtigen Dateien, nie von selbst in die Quarantäne. Alles läuft auf deinem Computer, es wird keine Datei gesendet.
pt Terceiro motor (inteligência artificial): analisa apenas os programas feitos para Windows (.exe, .dll), que podem chegar com um download ou um pendrive. Não é uma certeza e pode errar: o que encontra vai para Arquivos suspeitos, nunca para a quarentena por conta própria. Tudo funciona no seu computador, nenhum arquivo é enviado.
pl Trzeci silnik (sztuczna inteligencja): sprawdza tylko programy dla Windows (.exe, .dll), które mogą trafić tu z pobraniem lub na pendrivie. Nie daje pewności i może się mylić: to, co znajdzie, trafia do Podejrzanych plików, nigdy samo do kwarantanny. Wszystko działa na twoim komputerze, żaden plik nie jest wysyłany.
ru Третий движок (искусственный интеллект): проверяет только программы для Windows (.exe, .dll), которые могут попасть с загрузкой или на флешке. Это не гарантия, и он может ошибаться: то, что он находит, попадает в «Подозрительные файлы» и никогда само не отправляется в карантин. Всё работает на вашем компьютере, никакие файлы не отправляются.
zh 第三引擎（人工智能）：只检查为 Windows 制作的程序（.exe、.dll），它们可能随下载文件或 U 盘进来。它并非百分之百准确，也可能出错：它发现的内容会进入“可疑文件”，绝不会自行放入隔离区。一切都在你的电脑上运行，不会发送任何文件。
ja 3つ目のエンジン（人工知能）：ダウンロードや USB メモリで入ってくる可能性のある Windows 用のプログラム（.exe、.dll）だけを調べます。確実ではなく、誤ることもあります。見つけたものは「不審なファイル」に入り、自動で隔離されることはありません。すべてお使いのコンピューター内で動作し、ファイルは送信されません。
@@ Più file vengono analizzati insieme e usando più metodi di controllo. Una barra mostra percentuale e tempo rimasto. Non viene esclusa nessuna tua cartella: si saltano solo quelle virtuali del sistema e gli altri dischi collegati.
en Several files are analysed at once and with several checking methods. A bar shows the percentage and the time left. None of your folders is left out: only the system's virtual folders and other connected drives are skipped.
es Se analizan varios archivos a la vez y con varios métodos de control. Una barra muestra el porcentaje y el tiempo restante. No se excluye ninguna de tus carpetas: solo se omiten las carpetas virtuales del sistema y los otros discos conectados.
fr Plusieurs fichiers sont analysés en même temps et avec plusieurs méthodes de contrôle. Une barre indique le pourcentage et le temps restant. Aucun de vos dossiers n'est exclu : seuls les dossiers virtuels du système et les autres disques connectés sont ignorés.
de Mehrere Dateien werden gleichzeitig und mit mehreren Prüfverfahren analysiert. Ein Balken zeigt Prozent und Restzeit. Keiner deiner Ordner wird ausgelassen: Nur die virtuellen Ordner des Systems und andere angeschlossene Laufwerke werden übersprungen.
pt Vários arquivos são analisados ao mesmo tempo e com vários métodos de verificação. Uma barra mostra a porcentagem e o tempo restante. Nenhuma das suas pastas fica de fora: são ignoradas apenas as pastas virtuais do sistema e os outros discos conectados.
pl Kilka plików jest analizowanych jednocześnie i kilkoma metodami. Pasek pokazuje procent i pozostały czas. Żaden z twoich folderów nie jest pomijany: pomijane są tylko wirtualne foldery systemu i inne podłączone dyski.
ru Несколько файлов проверяются одновременно и несколькими способами. Полоса показывает проценты и оставшееся время. Ни одна из ваших папок не исключается: пропускаются только виртуальные папки системы и другие подключённые диски.
zh 多个文件会同时进行分析，并使用多种检查方法。进度条显示百分比和剩余时间。你的任何文件夹都不会被排除：只跳过系统的虚拟文件夹和其他已连接的磁盘。
ja 複数のファイルを同時に、複数の方法で確認します。バーで進行状況（%）と残り時間がわかります。あなたのフォルダーは1つも除外されません。スキップするのはシステムの仮想フォルダーと、接続されたほかのドライブだけです。
@@ Per andare veloce non si rianalizzano i file rimasti identici: se un file viene modificato o infettato torna a essere controllato, gli elenchi di minacce vengono riconfrontati ogni volta e ogni 30 giorni il motore rianalizza tutto. Foto, video, musica e file molto grandi non vengono analizzati.
en To be fast, files that haven't changed are not analysed again: if a file is modified or infected it is checked again, the threat lists are compared every time and every 30 days the engine re-analyses everything. Photos, videos, music and very large files are not analysed.
es Para ir rápido no se vuelven a analizar los archivos que siguen idénticos: si un archivo se modifica o se infecta vuelve a revisarse, las listas de amenazas se comparan cada vez y cada 30 días el motor vuelve a analizarlo todo. Las fotos, los vídeos, la música y los archivos muy grandes no se analizan.
fr Pour aller vite, les fichiers restés identiques ne sont pas réanalysés : si un fichier est modifié ou infecté, il est de nouveau vérifié, les listes de menaces sont comparées à chaque fois et tous les 30 jours le moteur réanalyse tout. Les photos, vidéos, musiques et très gros fichiers ne sont pas analysés.
de Damit es schnell geht, werden unveränderte Dateien nicht erneut analysiert: Wird eine Datei geändert oder infiziert, wird sie wieder geprüft, die Bedrohungslisten werden jedes Mal abgeglichen und alle 30 Tage analysiert die Engine alles neu. Fotos, Videos, Musik und sehr große Dateien werden nicht analysiert.
pt Para ser rápido, os arquivos que continuam iguais não são analisados de novo: se um arquivo for modificado ou infectado, volta a ser verificado, as listas de ameaças são comparadas todas as vezes e a cada 30 dias o motor analisa tudo novamente. Fotos, vídeos, músicas e arquivos muito grandes não são analisados.
pl Aby działać szybko, niezmienione pliki nie są analizowane ponownie: jeśli plik zostanie zmieniony lub zainfekowany, jest sprawdzany od nowa, listy zagrożeń są porównywane za każdym razem, a co 30 dni silnik analizuje wszystko od początku. Zdjęcia, filmy, muzyka i bardzo duże pliki nie są analizowane.
ru Для скорости не изменившиеся файлы не анализируются повторно: если файл изменён или заражён, он проверяется снова, списки угроз сверяются каждый раз, а раз в 30 дней движок анализирует всё заново. Фото, видео, музыка и очень большие файлы не анализируются.
zh 为了加快速度，内容未变的文件不会重复分析：文件一旦被修改或感染就会重新检查，威胁列表每次都会重新比对，引擎每 30 天会把所有内容重新分析一遍。照片、视频、音乐和超大文件不做分析。
ja 速く終わるように、変更されていないファイルは再解析しません。ファイルが変更されたり感染したりすれば再び確認し、脅威リストは毎回照合し、30日ごとにエンジンがすべてを解析し直します。写真、動画、音楽、非常に大きなファイルは解析しません。
@@ Autodifesa: se l'antivirus si chiude all'improvviso (un errore, o qualcuno che lo termina), si riapre da solo dopo qualche secondo. Per chiuderlo davvero usa Esci dal menu dell'icona o il tasto Esci in questa scheda. Un virus fatto apposta può riuscire a spegnerlo.
en Self-defence: if the antivirus closes suddenly (an error, or someone terminating it), it reopens by itself after a few seconds. To really close it, use Exit in the icon menu or the Exit button on this tab. A virus written on purpose may manage to switch it off.
es Autodefensa: si el antivirus se cierra de repente (un error o alguien que lo finaliza), vuelve a abrirse solo a los pocos segundos. Para cerrarlo de verdad, usa Salir en el menú del icono o el botón Salir de esta pestaña. Un virus hecho a propósito puede conseguir apagarlo.
fr Autodéfense : si l'antivirus se ferme soudainement (une erreur ou quelqu'un qui l'arrête), il se rouvre tout seul après quelques secondes. Pour le fermer vraiment, utilisez Quitter dans le menu de l'icône ou le bouton Quitter de cet onglet. Un virus fait exprès peut réussir à l'éteindre.
de Selbstschutz: Wird das Antivirus plötzlich beendet (durch einen Fehler oder weil jemand es beendet), öffnet es sich nach ein paar Sekunden von selbst wieder. Um es wirklich zu schließen, nutze Beenden im Menü des Symbols oder die Schaltfläche Beenden auf dieser Registerkarte. Ein eigens dafür geschriebener Virus kann es abschalten.
pt Autodefesa: se o antivírus fechar de repente (um erro ou alguém que o encerra), reabre sozinho depois de alguns segundos. Para fechá-lo de verdade, use Sair no menu do ícone ou o botão Sair nesta aba. Um vírus feito de propósito pode conseguir desligá-lo.
pl Samoobrona: jeśli antywirus nagle się zamknie (błąd albo ktoś go zakończy), po kilku sekundach sam otworzy się ponownie. Aby naprawdę go zamknąć, użyj Zakończ w menu ikony albo przycisku Zakończ na tej karcie. Specjalnie napisany wirus może zdołać go wyłączyć.
ru Самозащита: если антивирус внезапно закроется (ошибка или кто-то завершил его), через несколько секунд он откроется сам. Чтобы закрыть его по-настоящему, выберите «Выход» в меню значка или нажмите кнопку «Выход» на этой вкладке. Специально написанный вирус может суметь его отключить.
zh 自我保护：如果杀毒软件突然关闭（出错或被人结束），几秒钟后会自行重新打开。要真正关闭它，请使用图标菜单中的“退出”或本页的“退出”按钮。专门编写的病毒仍可能把它关掉。
ja 自己防衛：ウイルス対策が突然終了した場合（エラーや誰かによる終了）、数秒後に自動的に開き直します。本当に終了するには、アイコンのメニューの「終了」か、このタブの「終了」ボタンを使ってください。専用に作られたウイルスは停止できる可能性があります。
@@ Programmi appena avviati: se parte un programma che non è del sistema né installato e non è mai stato controllato, viene analizzato subito; se è una minaccia viene chiuso e messo in quarantena. Il controllo avviene pochi secondi dopo l'avvio, non prima.
en Newly started programs: if a program that is neither part of the system nor installed, and has never been checked, starts, it is analysed right away; if it is a threat it is closed and quarantined. The check happens a few seconds after it starts, not before.
es Programas recién iniciados: si arranca un programa que no es del sistema ni está instalado y nunca se ha revisado, se analiza de inmediato; si es una amenaza, se cierra y se pone en cuarentena. El control ocurre unos segundos después del inicio, no antes.
fr Programmes tout juste lancés : si un programme qui ne fait pas partie du système, n'est pas installé et n'a jamais été vérifié démarre, il est analysé aussitôt ; si c'est une menace, il est fermé et mis en quarantaine. Le contrôle a lieu quelques secondes après le lancement, pas avant.
de Neu gestartete Programme: Startet ein Programm, das weder zum System gehört noch installiert ist und noch nie geprüft wurde, wird es sofort analysiert; ist es eine Bedrohung, wird es geschlossen und in Quarantäne gesteckt. Die Prüfung erfolgt wenige Sekunden nach dem Start, nicht vorher.
pt Programas recém-iniciados: se começar um programa que não é do sistema nem está instalado e nunca foi verificado, ele é analisado na hora; se for uma ameaça, é fechado e colocado em quarentena. A verificação acontece alguns segundos depois da abertura, não antes.
pl Nowo uruchomione programy: jeśli uruchomi się program, który nie należy do systemu ani nie jest zainstalowany i nigdy nie był sprawdzany, zostaje od razu przeanalizowany; jeśli to zagrożenie, jest zamykany i trafia do kwarantanny. Sprawdzenie następuje kilka sekund po uruchomieniu, nie wcześniej.
ru Только что запущенные программы: если запускается программа, которая не является системной или установленной и ещё не проверялась, она сразу анализируется; если это угроза, она закрывается и помещается в карантин. Проверка происходит через несколько секунд после запуска, а не до него.
zh 新启动的程序：如果启动了一个既非系统程序、也未安装、且从未检查过的程序，会立即对它进行分析；如果是威胁，就会将其关闭并放入隔离区。检查发生在启动几秒钟之后，而不是之前。
ja 起動したばかりのプログラム：システムのものでもインストール済みでもなく、まだ確認したことのないプログラムが起動すると、すぐに解析します。脅威なら終了させて隔離します。確認は起動の数秒後で、起動前ではありません。
@@ Avvio del computer: se qualcosa si aggiunge ai programmi che partono da soli ricevi un avviso. Se non è del sistema né installato puoi disattivarlo con un pulsante, e riattivarlo quando vuoi da Strumenti, Programmi all'avvio.
en Computer startup: if something adds itself to the programs that start by themselves, you get a warning. If it is neither part of the system nor installed you can turn it off with a button, and turn it back on whenever you like from Tools, Startup programs.
es Inicio del equipo: si algo se añade a los programas que arrancan solos, recibes un aviso. Si no es del sistema ni está instalado, puedes desactivarlo con un botón y reactivarlo cuando quieras desde Herramientas, Programas de inicio.
fr Démarrage de l'ordinateur : si quelque chose s'ajoute aux programmes qui se lancent tout seuls, vous recevez un avertissement. S'il ne fait pas partie du système et n'est pas installé, vous pouvez le désactiver d'un bouton et le réactiver quand vous voulez depuis Outils, Programmes au démarrage.
de Computerstart: Trägt sich etwas bei den Programmen ein, die von selbst starten, bekommst du eine Warnung. Gehört es weder zum System noch ist es installiert, kannst du es mit einem Knopf deaktivieren und jederzeit unter Werkzeuge, Autostart-Programme wieder aktivieren.
pt Inicialização do computador: se algo se adicionar aos programas que iniciam sozinhos, você recebe um aviso. Se não for do sistema nem estiver instalado, pode desativá-lo com um botão e reativá-lo quando quiser em Ferramentas, Programas de inicialização.
pl Start komputera: jeśli coś dopisze się do programów uruchamiających się samoczynnie, dostaniesz ostrzeżenie. Jeśli nie należy do systemu ani nie jest zainstalowane, możesz je wyłączyć jednym przyciskiem i w każdej chwili włączyć z powrotem w Narzędzia, Programy startowe.
ru Запуск компьютера: если что-то добавляется в программы, запускающиеся сами, вы получите предупреждение. Если это не системная и не установленная программа, её можно отключить одной кнопкой и снова включить в любой момент в разделе «Инструменты», «Автозагрузка».
zh 电脑启动：如果有东西把自己加入自动运行的程序，你会收到提醒。如果它既非系统程序也未安装，可以一键停用，并随时在“工具”的“启动项”中重新启用。
ja コンピューターの起動：自動で起動するプログラムに何かが追加されると通知します。システムのものでもインストール済みでもない場合は、ボタンで無効にでき、「ツール」の「スタートアップ」からいつでも有効に戻せます。
@@ Scansione rapida settimanale: parte se da una settimana non ne fai una, quando non usi il computer da qualche minuto (dopo dieci giorni anche se lo stai usando). Se la fermi, se ne riparla la settimana dopo.
en Weekly quick scan: it starts if you haven't run one for a week, when you haven't used the computer for a few minutes (after ten days even if you are using it). If you stop it, it is postponed to the following week.
es Análisis rápido semanal: empieza si llevas una semana sin hacer uno, cuando no usas el equipo desde hace unos minutos (pasados diez días, aunque lo estés usando). Si lo detienes, queda para la semana siguiente.
fr Analyse rapide hebdomadaire : elle se lance si vous n'en avez pas fait depuis une semaine, quand vous n'utilisez pas l'ordinateur depuis quelques minutes (au bout de dix jours même si vous l'utilisez). Si vous l'arrêtez, elle est reportée à la semaine suivante.
de Wöchentlicher Schnellscan: Er startet, wenn seit einer Woche keiner gelaufen ist und du den Computer seit ein paar Minuten nicht benutzt (nach zehn Tagen auch, während du ihn benutzt). Stoppst du ihn, wird er auf die nächste Woche verschoben.
pt Verificação rápida semanal: começa se você não fizer uma há uma semana, quando não usa o computador há alguns minutos (depois de dez dias, mesmo que esteja usando). Se você a parar, fica para a semana seguinte.
pl Cotygodniowe szybkie skanowanie: rusza, jeśli od tygodnia żadnego nie było, gdy od kilku minut nie używasz komputera (po dziesięciu dniach nawet wtedy, gdy go używasz). Jeśli je zatrzymasz, wróci w następnym tygodniu.
ru Еженедельная быстрая проверка: запускается, если неделю её не было, когда вы несколько минут не пользуетесь компьютером (через десять дней — даже если пользуетесь). Если остановить её, она переносится на следующую неделю.
zh 每周快速扫描：如果一周没有扫描过，会在你几分钟没用电脑时开始（超过十天后即使你正在使用也会开始）。如果你停止它，就推迟到下一周。
ja 週1回のクイックスキャン：1週間スキャンしていない場合、コンピューターを数分間使っていないときに始まります（10日を過ぎると使用中でも始まります）。停止すると翌週に持ち越されます。
@@ Si avvia con il computer come piccola icona; la finestra si apre solo se la apri tu.
en It starts with the computer as a small icon; the window opens only if you open it.
es Se inicia con el equipo como un pequeño icono; la ventana solo se abre si la abres tú.
fr Il démarre avec l'ordinateur sous forme de petite icône ; la fenêtre ne s'ouvre que si vous l'ouvrez.
de Es startet mit dem Computer als kleines Symbol; das Fenster öffnet sich nur, wenn du es öffnest.
pt Inicia junto com o computador como um pequeno ícone; a janela só abre se você a abrir.
pl Uruchamia się razem z komputerem jako mała ikona; okno otwiera się tylko wtedy, gdy je otworzysz.
ru Запускается вместе с компьютером в виде маленького значка; окно открывается, только если открыть его самому.
zh 它随电脑启动，显示为一个小图标；只有你打开时窗口才会出现。
ja コンピューターと一緒に小さなアイコンとして起動します。ウィンドウは自分で開いたときだけ表示されます。
@@ L'icona dice come va. Verde: è tutto a posto. Gialla: ci sono file sospetti da controllare o l'aggiornamento è in ritardo. Rossa: c'è un problema, per esempio il motore non funziona, una minaccia non è ancora isolata, la guardia documenti ha dato l'allarme o le firme sono ferme da più di una settimana.
en The icon shows how things are. Green: everything is fine. Yellow: there are suspicious files to check or the update is late. Red: there's a problem, for example the engine doesn't work, a threat isn't isolated yet, document guard has raised the alarm or the signatures haven't updated for more than a week.
es El icono indica cómo va todo. Verde: todo está en orden. Amarillo: hay archivos sospechosos que revisar o la actualización va con retraso. Rojo: hay un problema, por ejemplo el motor no funciona, una amenaza aún no está aislada, el guardián de documentos ha dado la alarma o las firmas llevan más de una semana sin actualizarse.
fr L'icône indique où vous en êtes. Verte : tout va bien. Jaune : il y a des fichiers suspects à vérifier ou la mise à jour a du retard. Rouge : il y a un problème, par exemple le moteur ne fonctionne pas, une menace n'est pas encore isolée, la garde des documents a donné l'alerte ou les signatures ne sont plus mises à jour depuis plus d'une semaine.
de Das Symbol zeigt den Zustand. Grün: Alles ist in Ordnung. Gelb: Es gibt verdächtige Dateien zu prüfen oder das Update ist überfällig. Rot: Es gibt ein Problem, zum Beispiel funktioniert die Engine nicht, eine Bedrohung ist noch nicht isoliert, der Dokumentenwächter hat Alarm geschlagen oder die Signaturen wurden seit mehr als einer Woche nicht aktualisiert.
pt O ícone mostra como estão as coisas. Verde: está tudo bem. Amarelo: há arquivos suspeitos para verificar ou a atualização está atrasada. Vermelho: há um problema, por exemplo o motor não funciona, uma ameaça ainda não está isolada, a guarda de documentos deu o alarme ou as assinaturas não são atualizadas há mais de uma semana.
pl Ikona pokazuje, jak się sprawy mają. Zielona: wszystko w porządku. Żółta: są podejrzane pliki do sprawdzenia lub aktualizacja się spóźnia. Czerwona: jest problem, na przykład silnik nie działa, zagrożenie nie jest jeszcze odizolowane, strażnik dokumentów podniósł alarm albo sygnatury nie były aktualizowane od ponad tygodnia.
ru Значок показывает, как дела. Зелёный: всё в порядке. Жёлтый: есть подозрительные файлы для проверки или обновление запаздывает. Красный: есть проблема, например движок не работает, угроза ещё не изолирована, охрана документов подняла тревогу или сигнатуры не обновлялись больше недели.
zh 图标显示当前状态。绿色：一切正常。黄色：有可疑文件需要检查，或更新延迟。红色：出现问题，例如引擎无法工作、威胁尚未隔离、文档守卫发出了警报，或病毒库超过一周没有更新。
ja アイコンで状態がわかります。緑：問題ありません。黄：確認が必要な不審なファイルがあるか、更新が遅れています。赤：エンジンが動かない、脅威がまだ隔離されていない、ドキュメントガードが警告を出した、定義ファイルが1週間以上更新されていないなどの問題があります。
@@ Per non fare danni, alcune cose vengono solo segnalate in File sospetti, senza spostarle: i file del sistema, i programmi potenzialmente indesiderati, i nomi ingannevoli e le segnalazioni meno sicure su programmi già installati.
en To avoid doing damage, some things are only reported in Suspicious files, without moving them: system files, potentially unwanted programs, deceptive names and less certain reports about programs already installed.
es Para no causar daños, algunas cosas solo se señalan en Archivos sospechosos, sin moverlas: los archivos del sistema, los programas potencialmente no deseados, los nombres engañosos y los avisos menos seguros sobre programas ya instalados.
fr Pour ne rien abîmer, certaines choses sont seulement signalées dans Fichiers suspects, sans les déplacer : les fichiers du système, les programmes potentiellement indésirables, les noms trompeurs et les alertes moins sûres sur des programmes déjà installés.
de Um keinen Schaden anzurichten, werden manche Dinge nur unter Verdächtige Dateien gemeldet, ohne sie zu verschieben: Systemdateien, potenziell unerwünschte Programme, irreführende Namen und weniger sichere Meldungen zu bereits installierten Programmen.
pt Para não causar danos, algumas coisas são apenas sinalizadas em Arquivos suspeitos, sem serem movidas: os arquivos do sistema, os programas potencialmente indesejados, os nomes enganosos e os alertas menos seguros sobre programas já instalados.
pl Aby niczego nie uszkodzić, niektóre rzeczy są tylko zgłaszane w Podejrzanych plikach, bez przenoszenia: pliki systemowe, potencjalnie niechciane programy, mylące nazwy i mniej pewne zgłoszenia dotyczące już zainstalowanych programów.
ru Чтобы не навредить, некоторые объекты только отмечаются в «Подозрительных файлах» и не перемещаются: системные файлы, потенциально нежелательные программы, обманчивые имена и менее надёжные срабатывания на уже установленные программы.
zh 为避免造成损害，有些内容只在“可疑文件”中报告而不移动：系统文件、潜在不受欢迎的程序、具有欺骗性的文件名，以及对已安装程序的把握较低的报告。
ja 損害を防ぐため、次のものは移動せず「不審なファイル」で知らせるだけです：システムファイル、望ましくない可能性のあるプログラム、紛らわしい名前、インストール済みプログラムへの確度の低い検出。
@@ Anche il secondo motore è prudente: mette in quarantena solo file in Download, Desktop o cartelle temporanee; sui programmi installati si limita a segnalare.
en The second engine is careful too: it only quarantines files in Downloads, Desktop or temporary folders; on installed programs it only reports.
es El segundo motor también es prudente: solo pone en cuarentena archivos en Descargas, Escritorio o carpetas temporales; sobre los programas instalados se limita a avisar.
fr Le deuxième moteur est prudent lui aussi : il ne met en quarantaine que des fichiers dans Téléchargements, sur le Bureau ou dans les dossiers temporaires ; pour les programmes installés, il se contente de signaler.
de Auch die zweite Engine ist vorsichtig: Sie steckt nur Dateien aus Downloads, vom Desktop oder aus temporären Ordnern in Quarantäne; bei installierten Programmen meldet sie nur.
pt O segundo motor também é prudente: só coloca em quarentena arquivos em Downloads, na Área de trabalho ou em pastas temporárias; nos programas instalados apenas avisa.
pl Drugi silnik też jest ostrożny: do kwarantanny przenosi tylko pliki z Pobranych, Pulpitu lub folderów tymczasowych; w przypadku zainstalowanych programów tylko zgłasza.
ru Второй движок тоже осторожен: в карантин он помещает только файлы из «Загрузок», с рабочего стола и из временных папок; об установленных программах он лишь сообщает.
zh 第二引擎同样谨慎：只隔离下载文件夹、桌面或临时文件夹中的文件；对已安装的程序只作报告。
ja 2つ目のエンジンも慎重です。隔離するのはダウンロード、デスクトップ、一時フォルダーのファイルだけで、インストール済みのプログラムは通知するだけです。
@@ Non vengono segnalati affatto i file noti come legittimi e le semplici anomalie dei file.
en Files known to be legitimate and simple file anomalies are not reported at all.
es Los archivos conocidos como legítimos y las simples anomalías de los archivos no se señalan en absoluto.
fr Les fichiers connus comme légitimes et les simples anomalies de fichiers ne sont pas du tout signalés.
de Als legitim bekannte Dateien und bloße Dateiauffälligkeiten werden gar nicht gemeldet.
pt Os arquivos conhecidos como legítimos e as simples anomalias de arquivo não são sinalizados de forma alguma.
pl Pliki znane jako prawidłowe i zwykłe anomalie plików w ogóle nie są zgłaszane.
ru Файлы, известные как безопасные, и простые аномалии файлов вообще не отмечаются.
zh 已知的正常文件和单纯的文件异常完全不会报告。
ja 正規と分かっているファイルや、単なるファイルの異常は一切通知しません。
@@ Fa eccezione il file di prova degli antivirus (EICAR), che viene riconosciuto sempre.
en The exception is the antivirus test file (EICAR), which is always recognised.
es La excepción es el archivo de prueba de los antivirus (EICAR), que se reconoce siempre.
fr Exception : le fichier de test des antivirus (EICAR), toujours reconnu.
de Eine Ausnahme ist die Antiviren-Testdatei (EICAR), die immer erkannt wird.
pt A exceção é o arquivo de teste dos antivírus (EICAR), que é sempre reconhecido.
pl Wyjątkiem jest testowy plik antywirusów (EICAR), który jest zawsze rozpoznawany.
ru Исключение — тестовый файл антивирусов (EICAR): он распознаётся всегда.
zh 例外是杀毒软件测试文件（EICAR），它总会被识别出来。
ja 例外はウイルス対策のテストファイル（EICAR）で、常に検出されます。
@@ Controllo del PC: firewall, aggiornamenti o protezioni del sistema, cifratura del disco e file hosts.
en PC check: firewall, system updates or protections, disk encryption and the hosts file.
es Revisión del PC: firewall, actualizaciones o protecciones del sistema, cifrado del disco y archivo hosts.
fr Contrôle du PC : pare-feu, mises à jour ou protections du système, chiffrement du disque et fichier hosts.
de PC-Prüfung: Firewall, Updates oder Schutzfunktionen des Systems, Festplattenverschlüsselung und Hosts-Datei.
pt Verificação do PC: firewall, atualizações ou proteções do sistema, criptografia do disco e arquivo hosts.
pl Kontrola komputera: zapora, aktualizacje lub zabezpieczenia systemu, szyfrowanie dysku i plik hosts.
ru Проверка ПК: брандмауэр, обновления или средства защиты системы, шифрование диска и файл hosts.
zh 电脑检查：防火墙、系统更新或系统保护、磁盘加密和 hosts 文件。
ja PC チェック：ファイアウォール、システムの更新や保護機能、ディスクの暗号化、hosts ファイル。
@@ Programmi all'avvio: tutto ciò che parte da solo, con la possibilità di disattivare e riattivare le voci.
en Startup programs: everything that starts by itself, with the option to turn entries off and back on.
es Programas de inicio: todo lo que arranca solo, con la posibilidad de desactivar y reactivar las entradas.
fr Programmes au démarrage : tout ce qui se lance tout seul, avec la possibilité de désactiver et de réactiver les entrées.
de Autostart-Programme: alles, was von selbst startet, mit der Möglichkeit, Einträge zu deaktivieren und wieder zu aktivieren.
pt Programas de inicialização: tudo o que inicia sozinho, com a possibilidade de desativar e reativar as entradas.
pl Programy startowe: wszystko, co uruchamia się samoczynnie, z możliwością wyłączania i ponownego włączania wpisów.
ru Автозагрузка: всё, что запускается само, с возможностью отключать и снова включать записи.
zh 启动项：所有自动运行的内容，可以停用和重新启用。
ja スタートアップ：自動で起動するものの一覧です。項目の無効化と再有効化ができます。
@@ Programmi in esecuzione: in cima quelli che non sono del sistema, con la possibilità di chiuderli o scansionarli.
en Running programs: those that aren't part of the system are at the top, with the option to close or scan them.
es Programas en ejecución: arriba los que no son del sistema, con la posibilidad de cerrarlos o analizarlos.
fr Programmes en cours : en haut ceux qui ne font pas partie du système, avec la possibilité de les fermer ou de les analyser.
de Laufende Programme: oben die, die nicht zum System gehören, mit der Möglichkeit, sie zu beenden oder zu scannen.
pt Programas em execução: no topo os que não são do sistema, com a possibilidade de fechá-los ou verificá-los.
pl Uruchomione programy: na górze te, które nie należą do systemu, z możliwością ich zamknięcia lub przeskanowania.
ru Запущенные программы: сверху — не относящиеся к системе, с возможностью закрыть или проверить их.
zh 正在运行的程序：非系统程序排在最前，可以关闭或扫描它们。
ja 実行中のプログラム：システム以外のものが上に表示され、終了やスキャンができます。
@@ Analizza un file: impronta ed esito dei controlli di un singolo file.
en Analyse a file: fingerprint and check results of a single file.
es Analizar un archivo: huella y resultado de los controles de un solo archivo.
fr Analyser un fichier : empreinte et résultat des contrôles d'un fichier.
de Datei analysieren: Fingerabdruck und Prüfergebnisse einer einzelnen Datei.
pt Analisar um arquivo: impressão digital e resultado das verificações de um único arquivo.
pl Analiza pliku: odcisk i wyniki kontroli pojedynczego pliku.
ru Анализ файла: отпечаток и результаты проверок одного файла.
zh 分析文件：单个文件的指纹和检查结果。
ja ファイルの解析：1つのファイルの指紋と確認結果を表示します。
@@ Il programma parla italiano, inglese, spagnolo, francese, tedesco, portoghese, polacco, russo, cinese e giapponese. All'installazione prende quella del sistema e la cambi quando vuoi da Strumenti, in alto a destra: il programma si riavvia in un attimo nella lingua scelta.
en The program speaks Italian, English, Spanish, French, German, Portuguese, Polish, Russian, Chinese and Japanese. During installation it takes the system's language and you can change it whenever you like from Tools, at the top right: the program restarts in a moment in the chosen language.
es El programa habla italiano, inglés, español, francés, alemán, portugués, polaco, ruso, chino y japonés. Al instalarse toma el idioma del sistema y lo cambias cuando quieras en Herramientas, arriba a la derecha: el programa se reinicia en un momento en el idioma elegido.
fr Le programme parle italien, anglais, espagnol, français, allemand, portugais, polonais, russe, chinois et japonais. À l'installation, il prend la langue du système, et vous la changez quand vous voulez dans Outils, en haut à droite : le programme redémarre en un instant dans la langue choisie.
de Das Programm spricht Italienisch, Englisch, Spanisch, Französisch, Deutsch, Portugiesisch, Polnisch, Russisch, Chinesisch und Japanisch. Bei der Installation übernimmt es die Systemsprache, und du kannst sie jederzeit unter Werkzeuge oben rechts ändern: Das Programm startet im Nu in der gewählten Sprache neu.
pt O programa fala italiano, inglês, espanhol, francês, alemão, português, polonês, russo, chinês e japonês. Na instalação, adota o idioma do sistema e você pode mudá-lo quando quiser em Ferramentas, no canto superior direito: o programa reinicia num instante no idioma escolhido.
pl Program mówi po włosku, angielsku, hiszpańsku, francusku, niemiecku, portugalsku, polsku, rosyjsku, chińsku i japońsku. Podczas instalacji przyjmuje język systemu, a zmienisz go w każdej chwili w Narzędzia, u góry po prawej: program od razu uruchomi się ponownie w wybranym języku.
ru Программа говорит на итальянском, английском, испанском, французском, немецком, португальском, польском, русском, китайском и японском. При установке берётся язык системы, а сменить его можно в любой момент в «Инструментах», вверху справа: программа мгновенно перезапустится на выбранном языке.
zh 本程序支持意大利语、英语、西班牙语、法语、德语、葡萄牙语、波兰语、俄语、中文和日语。安装时采用系统语言，你可以随时在“工具”右上角更改：程序会立即以所选语言重新启动。
ja このプログラムはイタリア語、英語、スペイン語、フランス語、ドイツ語、ポルトガル語、ポーランド語、ロシア語、中国語、日本語に対応しています。インストール時にはシステムの言語になり、「ツール」の右上でいつでも変更できます。プログラムはすぐに選んだ言語で再起動します。
@@ I colori seguono il tema chiaro o scuro del sistema. Sui computer con poca memoria il motore si carica solo quando serve.
en Colours follow the system's light or dark theme. On computers with little memory the engine is loaded only when needed.
es Los colores siguen el tema claro u oscuro del sistema. En equipos con poca memoria, el motor se carga solo cuando hace falta.
fr Les couleurs suivent le thème clair ou sombre du système. Sur les ordinateurs avec peu de mémoire, le moteur ne se charge que lorsque c'est nécessaire.
de Die Farben folgen dem hellen oder dunklen Design des Systems. Auf Computern mit wenig Arbeitsspeicher wird die Engine nur bei Bedarf geladen.
pt As cores seguem o tema claro ou escuro do sistema. Em computadores com pouca memória, o motor só é carregado quando necessário.
pl Kolory dopasowują się do jasnego lub ciemnego motywu systemu. Na komputerach z małą ilością pamięci silnik ładuje się tylko wtedy, gdy jest potrzebny.
ru Цвета следуют светлой или тёмной теме системы. На компьютерах с небольшим объёмом памяти движок загружается только при необходимости.
zh 界面颜色跟随系统的浅色或深色主题。在内存较小的电脑上，引擎只在需要时加载。
ja 配色はシステムのライトまたはダークのテーマに合わせます。メモリの少ないコンピューターでは、必要なときだけエンジンを読み込みます。
@@ Il nome utente viene cancellato dal testo, anche quando sta nel nome di una cartella o di un file; restano gli altri nomi di file e programmi.
en The user name is removed from the text, also when it is part of a folder or file name; other file and program names remain.
es El nombre de usuario se borra del texto, también cuando está en el nombre de una carpeta o de un archivo; quedan los demás nombres de archivos y programas.
fr Le nom d'utilisateur est effacé du texte, même lorsqu'il figure dans le nom d'un dossier ou d'un fichier ; les autres noms de fichiers et de programmes restent.
de Der Benutzername wird aus dem Text entfernt, auch wenn er im Namen eines Ordners oder einer Datei steht; andere Datei- und Programmnamen bleiben.
pt O nome de usuário é removido do texto, mesmo quando faz parte do nome de uma pasta ou de um arquivo; os outros nomes de arquivos e programas permanecem.
pl Nazwa użytkownika jest usuwana z tekstu, także gdy jest częścią nazwy folderu lub pliku; pozostałe nazwy plików i programów zostają.
ru Имя пользователя удаляется из текста, даже если оно входит в название папки или файла; остальные названия файлов и программ остаются.
zh 文本中的用户名会被删除，即使它出现在文件夹或文件名称中；其他文件名和程序名会保留。
ja ユーザー名は、フォルダー名やファイル名に含まれる場合も含めて本文から削除されます。その他のファイル名やプログラム名は残ります。
@@ Non blocca i file mentre li apri: un programma pericoloso viene chiuso dopo essere partito, non prima.
en It doesn't block files while you open them: a dangerous program is closed after it has started, not before.
es No bloquea los archivos mientras los abres: un programa peligroso se cierra después de haberse iniciado, no antes.
fr Il ne bloque pas les fichiers pendant que vous les ouvrez : un programme dangereux est fermé après son lancement, pas avant.
de Es blockiert keine Dateien beim Öffnen: Ein gefährliches Programm wird erst nach dem Start beendet, nicht vorher.
pt Não bloqueia os arquivos enquanto você os abre: um programa perigoso é fechado depois de ter iniciado, não antes.
pl Nie blokuje plików w chwili ich otwierania: niebezpieczny program jest zamykany po uruchomieniu, nie przed nim.
ru Он не блокирует файлы в момент открытия: опасная программа закрывается уже после запуска, а не до него.
zh 它不会在你打开文件时进行拦截：危险程序是在启动之后才被关闭，而不是之前。
ja ファイルを開く瞬間にブロックすることはできません。危険なプログラムは起動した後に終了させるもので、事前には止められません。
@@ Il controllo dei programmi avviati guarda il programma, non gli script eseguiti tramite altri programmi.
en The check on started programs looks at the program, not at the scripts run through other programs.
es El control de los programas iniciados mira el programa, no los scripts ejecutados a través de otros programas.
fr Le contrôle des programmes lancés regarde le programme, pas les scripts exécutés par d'autres programmes.
de Die Prüfung gestarteter Programme betrachtet das Programm, nicht die Skripte, die über andere Programme ausgeführt werden.
pt A verificação dos programas iniciados olha o programa, não os scripts executados por meio de outros programas.
pl Kontrola uruchamianych programów dotyczy samego programu, a nie skryptów wykonywanych przez inne programy.
ru Проверка запущенных программ смотрит на саму программу, а не на скрипты, выполняемые через другие программы.
zh 对启动程序的检查针对的是程序本身，而不是通过其他程序运行的脚本。
ja 起動したプログラムの確認はプログラム本体が対象で、ほかのプログラムを通じて実行されるスクリプトは対象外です。
@@ Dal tasto destro su un file o una cartella: "Script", poi "Scansiona con Mio Antivirus" (in KDE la voce è direttamente nel menu).
en From the right-click menu on a file or folder: "Scripts", then "Scan with Mio Antivirus" (in KDE the entry is directly in the menu).
es Con el botón derecho sobre un archivo o una carpeta: "Scripts" y luego "Analizar con Mio Antivirus" (en KDE la opción está directamente en el menú).
fr Avec le clic droit sur un fichier ou un dossier : « Scripts », puis « Analyser avec Mio Antivirus » (sous KDE, l'entrée est directement dans le menu).
de Per Rechtsklick auf eine Datei oder einen Ordner: „Skripte“, dann „Mit Mio Antivirus scannen“ (in KDE steht der Eintrag direkt im Menü).
pt Com o botão direito sobre um arquivo ou uma pasta: "Scripts" e depois "Verificar com Mio Antivirus" (no KDE a opção fica direto no menu).
pl Prawym przyciskiem na pliku lub folderze: „Skrypty”, potem „Skanuj za pomocą Mio Antivirus” (w KDE pozycja jest od razu w menu).
ru Правой кнопкой по файлу или папке: «Сценарии», затем «Проверить с помощью Mio Antivirus» (в KDE пункт находится прямо в меню).
zh 右键单击文件或文件夹：先选“脚本”，再选“使用 Mio Antivirus 扫描”（在 KDE 中该项直接显示在菜单里）。
ja ファイルやフォルダーを右クリックして「スクリプト」、次に「Mio Antivirus でスキャン」を選びます（KDE ではメニューに直接表示されます）。
@@ Guardia documenti: mette dei file esca nascosti in Documenti e Immagini, dentro una cartella «!Mio Antivirus - non cancellare», e nota i documenti rinominati a raffica, come fanno i virus che cifrano i file. Quando succede mette in pausa i programmi sconosciuti che stanno scrivendo e ti chiede se chiuderli o riattivarli. Non ferma i programmi del sistema o installati, e un solo file esca cancellato o salvato di nuovo non fa scattare l'allarme. Interviene dopo i primi file toccati, non prima.
en Document guard: puts hidden decoy files in Documents and Pictures, inside a folder called “!Mio Antivirus - do not delete”, and notices documents being renamed in bursts, as file-encrypting viruses do. When that happens it pauses unknown programs that are writing and asks you whether to close them or resume them. It doesn't stop system or installed programs, and a single decoy deleted or saved again doesn't raise the alarm. It steps in after the first files are touched, not before.
es Guardián de documentos: pone archivos señuelo ocultos en Documentos e Imágenes, dentro de una carpeta «!Mio Antivirus - no borrar», y detecta documentos renombrados en ráfaga, como hacen los virus que cifran archivos. Cuando ocurre, pone en pausa los programas desconocidos que están escribiendo y te pregunta si cerrarlos o reactivarlos. No detiene los programas del sistema ni los instalados, y un solo señuelo borrado o guardado de nuevo no dispara la alarma. Actúa después de los primeros archivos tocados, no antes.
fr Garde des documents : elle place des fichiers leurres cachés dans Documents et Images, dans un dossier « !Mio Antivirus - ne pas supprimer », et remarque les documents renommés en rafale, comme le font les virus qui chiffrent les fichiers. Quand cela arrive, elle met en pause les programmes inconnus qui sont en train d'écrire et vous demande s'il faut les fermer ou les relancer. Elle n'arrête pas les programmes du système ni les programmes installés, et un seul leurre supprimé ou réenregistré ne déclenche pas l'alerte. Elle intervient après les premiers fichiers touchés, pas avant.
de Dokumentenwächter: legt versteckte Köderdateien in Dokumente und Bilder an, in einem Ordner „!Mio Antivirus - nicht löschen“, und bemerkt, wenn Dokumente reihenweise umbenannt werden, wie es Verschlüsselungsviren tun. Dann hält er unbekannte Programme an, die gerade schreiben, und fragt, ob sie geschlossen oder fortgesetzt werden sollen. System- und installierte Programme hält er nicht an, und eine einzige gelöschte oder neu gespeicherte Köderdatei löst keinen Alarm aus. Er greift nach den ersten betroffenen Dateien ein, nicht vorher.
pt Guarda de documentos: coloca arquivos isca ocultos em Documentos e Imagens, numa pasta «!Mio Antivirus - não apagar», e detecta documentos renomeados em série, como fazem os vírus que criptografam arquivos. Quando isso acontece, pausa os programas desconhecidos que estão gravando e pergunta se deve fechá-los ou retomá-los. Não para programas do sistema nem instalados, e uma única isca apagada ou salva de novo não dispara o alarme. Intervém depois dos primeiros arquivos tocados, não antes.
pl Strażnik dokumentów: umieszcza ukryte pliki-przynęty w Dokumentach i Obrazach, w folderze „!Mio Antivirus - nie usuwać”, oraz zauważa seryjne zmiany nazw dokumentów, jak robią wirusy szyfrujące pliki. Wtedy wstrzymuje nieznane programy, które właśnie zapisują, i pyta, czy je zamknąć, czy wznowić. Nie zatrzymuje programów systemowych ani zainstalowanych, a jedna usunięta lub ponownie zapisana przynęta nie wywołuje alarmu. Działa po pierwszych naruszonych plikach, nie przed nimi.
ru Охрана документов: размещает скрытые файлы-приманки в Документах и Изображениях, в папке «!Mio Antivirus - не удалять», и замечает массовое переименование документов, как делают вирусы-шифровальщики. В этом случае она приостанавливает неизвестные программы, которые что-то записывают, и спрашивает, закрыть их или возобновить. Системные и установленные программы она не останавливает, а одна удалённая или заново сохранённая приманка не вызывает тревогу. Она вмешивается после первых затронутых файлов, а не до.
zh 文档守卫：在“文档”和“图片”中名为“!Mio Antivirus - 请勿删除”的文件夹里放置隐藏的诱饵文件，并留意像加密病毒那样成批重命名文档的行为。发生这种情况时，它会暂停正在写入的未知程序，并询问你是关闭还是恢复它们。它不会暂停系统程序或已安装的程序，单个诱饵文件被删除或重新保存也不会触发警报。它在最初几个文件被改动之后才介入，而不是之前。
ja ドキュメントガード：ドキュメントとピクチャの中の「!Mio Antivirus - 削除しないで」フォルダーに隠しおとりファイルを置き、ファイル暗号化ウイルスのように文書が一斉に名前変更されるのを検知します。そのときは、書き込み中の不明なプログラムを一時停止し、終了するか再開するかを尋ねます。システムやインストール済みのプログラムは停止しません。また、おとりが1つ削除されたり保存し直されたりしただけでは警告しません。最初の数ファイルが変更された後に対応するもので、事前には防げません。
@@ Un solo aggiornamento, con una sola barra, porta sul computer tutte le definizioni, che arrivano da fonti pubbliche; quelle dei motori vengono provate prima di usarle. Quando lo apri, il programma si aggiorna se l'ultimo aggiornamento ha più di sei ore. Aprendo la scheda Aggiornamenti (o premendo Aggiorna) per prima cosa cerca una versione nuova del programma: se c'è, la installa, si riavvia e solo dopo aggiorna le definizioni. Le firme del motore principale le scarica il sistema, da solo. In Cronologia, per ogni giorno, resta l'ultimo aggiornamento riuscito e l'eventuale ultimo non riuscito.
en A single update, with a single bar, brings all the definitions to the computer; they come from public sources, and those of the engines are tested before being used. When you open it, the program updates itself if the last update is more than six hours old. When you open the Updates tab (or press Update) it first looks for a new version of the program: if there is one, it installs it, restarts and only then updates the definitions. The system downloads the signatures of the main engine by itself. History keeps, for each day, the last successful update and the last failed one, if any.
es Una sola actualización, con una sola barra, trae al equipo todas las definiciones, que proceden de fuentes públicas; las de los motores se prueban antes de usarlas. Cuando lo abres, el programa se actualiza si la última actualización tiene más de seis horas. Al abrir la pestaña Actualizaciones (o al pulsar Actualizar), lo primero que hace es buscar una versión nueva del programa: si la hay, la instala, se reinicia y solo después actualiza las definiciones. Las firmas del motor principal las descarga el propio sistema. En el Historial, para cada día, queda la última actualización correcta y la última fallida, si la hay.
fr Une seule mise à jour, avec une seule barre, apporte sur l'ordinateur toutes les définitions, issues de sources publiques ; celles des moteurs sont testées avant d'être utilisées. Quand vous l'ouvrez, le programme se met à jour si la dernière mise à jour date de plus de six heures. Quand vous ouvrez l'onglet Mises à jour (ou appuyez sur Mettre à jour), il cherche d'abord une nouvelle version du programme : s'il y en a une, il l'installe, redémarre et seulement ensuite met à jour les définitions. Les signatures du moteur principal sont téléchargées par le système lui-même. L'Historique garde, pour chaque jour, la dernière mise à jour réussie et la dernière échouée, le cas échéant.
de Ein einziges Update mit einem einzigen Balken bringt alle Definitionen auf den Computer; sie stammen aus öffentlichen Quellen, und die der Engines werden vor der Verwendung getestet. Beim Öffnen aktualisiert sich das Programm, wenn das letzte Update älter als sechs Stunden ist. Öffnest du den Reiter Updates (oder drückst Aktualisieren), sucht es zuerst nach einer neuen Programmversion: Gibt es eine, installiert es sie, startet neu und aktualisiert erst danach die Definitionen. Die Signaturen der Hauptengine lädt das System selbst herunter. Der Verlauf behält pro Tag das letzte erfolgreiche und gegebenenfalls das letzte fehlgeschlagene Update.
pt Uma única atualização, com uma única barra, traz para o computador todas as definições, que vêm de fontes públicas; as dos motores são testadas antes de serem usadas. Quando você o abre, o programa se atualiza se a última atualização tiver mais de seis horas. Ao abrir a aba Atualizações (ou ao clicar em Atualizar), primeiro ele procura uma nova versão do programa: se houver, instala, reinicia e só depois atualiza as definições. As assinaturas do motor principal são baixadas pelo próprio sistema. O Histórico guarda, para cada dia, a última atualização bem-sucedida e a última que falhou, se houver.
pl Jedna aktualizacja, z jednym paskiem, sprowadza na komputer wszystkie definicje; pochodzą z publicznych źródeł, a definicje silników są testowane przed użyciem. Po otwarciu program aktualizuje się, jeśli od ostatniej aktualizacji minęło ponad sześć godzin. Po otwarciu karty Aktualizacje (lub naciśnięciu Aktualizuj) najpierw szuka nowej wersji programu: jeśli jest, instaluje ją, uruchamia się ponownie i dopiero potem aktualizuje definicje. Sygnatury głównego silnika pobiera sam system. Historia zachowuje dla każdego dnia ostatnią udaną aktualizację i ostatnią nieudaną, jeśli była.
ru Одно обновление с одной полосой доставляет на компьютер все определения; они берутся из открытых источников, а определения движков перед использованием проверяются. При открытии программа обновляется, если с последнего обновления прошло больше шести часов. Когда вы открываете вкладку «Обновления» (или нажимаете «Обновить»), сначала ищется новая версия программы: если она есть, программа устанавливает её, перезапускается и только потом обновляет определения. Сигнатуры основного движка загружает сама система. В истории за каждый день остаются последнее успешное обновление и последнее неудачное, если было.
zh 只需一次更新、一个进度条，即可把所有定义库带到电脑上；它们来自公开来源，其中引擎的定义库在使用前会先经过测试。打开程序时，如果距上次更新超过六小时，程序会自动更新。打开“更新”选项卡（或点击“更新”）时，会先查找程序的新版本：如果有，就安装、重启，然后再更新定义库。主引擎的特征库由系统自行下载。历史记录中每天保留最后一次成功的更新，以及最后一次失败的更新（如有）。
ja 1回の更新、1本のバーで、すべての定義ファイルがパソコンに届きます。定義ファイルは公開されている情報源から取得し、エンジンのものは使う前にテストします。プログラムを開いたとき、最後の更新から6時間以上たっていれば自動的に更新します。「更新」タブを開く（または「更新」ボタンを押す）と、まずプログラムの新しいバージョンを確認します。あればインストールして再起動し、その後で定義ファイルを更新します。メインエンジンの定義ファイルはシステムが自動で取得します。履歴には日ごとに最後に成功した更新と、あれば最後に失敗した更新が残ります。
@@ Guardia documenti: mette dei file esca nascosti in Documenti e Immagini, dentro una cartella «!Mio Antivirus - non cancellare», e controlla se qualcosa li modifica, come fanno i virus che cifrano i file. Quando succede ti avvisa: su macOS, senza i permessi di amministratore, non può sapere quale programma sta scrivendo e quindi non lo ferma. In quel caso fai una scansione.
en Document guard: puts hidden decoy files in Documents and Pictures, inside a folder called “!Mio Antivirus - do not delete”, and checks whether something changes them, as file-encrypting viruses do. When that happens it warns you: on macOS, without administrator rights, it cannot know which program is writing and therefore doesn't stop it. In that case run a scan.
es Guardián de documentos: pone archivos señuelo ocultos en Documentos e Imágenes, dentro de una carpeta «!Mio Antivirus - no borrar», y comprueba si algo los modifica, como hacen los virus que cifran archivos. Cuando ocurre, te avisa: en macOS, sin permisos de administrador, no puede saber qué programa está escribiendo y por eso no lo detiene. En ese caso, haz un análisis.
fr Garde des documents : elle place des fichiers leurres cachés dans Documents et Images, dans un dossier « !Mio Antivirus - ne pas supprimer », et vérifie si quelque chose les modifie, comme le font les virus qui chiffrent les fichiers. Quand cela arrive, elle vous prévient : sous macOS, sans droits d'administrateur, elle ne peut pas savoir quel programme écrit et ne l'arrête donc pas. Dans ce cas, lancez une analyse.
de Dokumentenwächter: legt versteckte Köderdateien in Dokumente und Bilder an, in einem Ordner „!Mio Antivirus - nicht löschen“, und prüft, ob etwas sie verändert, wie es Verschlüsselungsviren tun. Dann warnt er dich: Unter macOS kann er ohne Administratorrechte nicht wissen, welches Programm schreibt, und hält es deshalb nicht an. Führe in dem Fall einen Scan durch.
pt Guarda de documentos: coloca arquivos isca ocultos em Documentos e Imagens, numa pasta «!Mio Antivirus - não apagar», e verifica se algo os altera, como fazem os vírus que criptografam arquivos. Quando isso acontece, avisa você: no macOS, sem permissão de administrador, não consegue saber qual programa está gravando e por isso não o detém. Nesse caso, faça uma verificação.
pl Strażnik dokumentów: umieszcza ukryte pliki-przynęty w Dokumentach i Obrazach, w folderze „!Mio Antivirus - nie usuwać”, i sprawdza, czy coś je zmienia, jak robią wirusy szyfrujące pliki. Wtedy cię ostrzega: w systemie macOS bez uprawnień administratora nie może wiedzieć, który program zapisuje, więc go nie zatrzymuje. W takim przypadku uruchom skanowanie.
ru Охрана документов: размещает скрытые файлы-приманки в Документах и Изображениях, в папке «!Mio Antivirus - не удалять», и проверяет, не изменяет ли их что-то, как делают вирусы-шифровальщики. В этом случае она предупреждает: в macOS без прав администратора нельзя узнать, какая программа пишет, поэтому она её не останавливает. В таком случае запустите проверку.
zh 文档守卫：在“文档”和“图片”中名为“!Mio Antivirus - 请勿删除”的文件夹里放置隐藏的诱饵文件，并检查是否有东西像加密病毒那样修改它们。发生这种情况时它会提醒你：在 macOS 上，没有管理员权限就无法知道是哪个程序在写入，因此不会阻止它。这时请进行一次扫描。
ja ドキュメントガード：ドキュメントとピクチャの中の「!Mio Antivirus - 削除しないで」フォルダーに隠しおとりファイルを置き、ファイル暗号化ウイルスのように何かがそれを変更しないかを確認します。変更されると警告します。macOS では管理者権限がないとどのプログラムが書き込んでいるか分からないため、停止はしません。その場合はスキャンしてください。
@@ Nei computer a 32 bit il secondo motore non c'è.
en On 32-bit computers there is no second engine.
es En los equipos de 32 bits no está el segundo motor.
fr Sur les ordinateurs 32 bits, il n'y a pas de deuxième moteur.
de Auf 32-Bit-Computern gibt es die zweite Engine nicht.
pt Em computadores de 32 bits não há o segundo motor.
pl Na komputerach 32-bitowych nie ma drugiego silnika.
ru На 32-разрядных компьютерах второго движка нет.
zh 32 位电脑上没有第二引擎。
ja 32ビットのコンピューターには2つ目のエンジンはありません。
"""


HELPER_JOBS = {GUARDIAN_ARG: guardian_job, "--prova-firme": prova_firme, "--motore2": motore2, "--motore3": motore3,
               "--compila-regole": compila_regole, "--prova-icona": tray_probe, "--integra": integrate_job}


def main():
    if sys.argv[1:2] and sys.argv[1] in HELPER_JOBS:  # processo di appoggio: niente finestra
        sys.exit(HELPER_JOBS[sys.argv[1]](*sys.argv[2:]))
    newer = None if os.environ.get("MIO_BASE") else downloaded_version()
    if newer:
        os.environ["MIO_BASE"] = str(BASE_FILE)
        started = time.time()
        try:
            import runpy
            runpy.run_path(str(newer), run_name="__main__")
            return
        except Exception as e:  # versione difettosa: la scarto e uso quella installata
            debug(f"versione scaricata non avviabile: {e!r}")
            if time.time() - started < 60:  # non e' partita: non va riprovata
                mark_bad_version()
            shutil.rmtree(UPDATE_DIR, ignore_errors=True)
            os.environ.pop("MIO_BASE", None)
            half = getattr(sys, "_mio_istanza", None)
            if half:  # era gia' partita a meta' (istanza presa, icona): riparto da un processo pulito
                half.close()
                try:
                    start_again(sys.argv[1:])
                    os._exit(0)
                except OSError as again:
                    debug(f"riavvio: {again}")
    new_log_for_new_version()
    install_error_hooks()
    args = sys.argv[1:]
    target = None
    if "--scan" in args and args.index("--scan") + 1 < len(args):
        target = command_path(args[args.index("--scan") + 1])
    server = acquire_instance()
    if os.environ.pop("MIO_RIAVVIO", None):  # riavvio: la copia di prima puo' metterci un attimo a chiudersi
        end = time.time() + 10
        while server is None and time.time() < end:
            time.sleep(0.2)
            server = acquire_instance()
    if server is None:
        # gia' aperto: avviato con Windows non deve far comparire la finestra
        if "--tray" in args and not target:
            return
        if send_to_running("scan:" + target if target else "show"):
            return  # il programma e' gia' aperto: ci pensa lui
    try:
        app = App(server, start_hidden="--tray" in args, scan_target=target, open_tools="--strumenti" in args,
                  reopened="--riaperto" in args)
    except Exception as e:
        # versione scaricata che non parte: la scarto e riapro quella installata, anche se quest'ultima
        # e' vecchia e da sola non saprebbe farlo (resterebbe chiusa)
        if not server or Path(__file__).resolve() == BASE_FILE:
            raise
        debug(f"versione scaricata non avviabile: {e!r}")
        mark_bad_version()
        shutil.rmtree(UPDATE_DIR, ignore_errors=True)
        server.close()
        start_again(args)
        os._exit(0)
    app.mainloop()


if __name__ == "__main__":
    main()
