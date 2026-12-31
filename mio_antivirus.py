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
import os
import platform
import traceback
import queue
import re
import shutil
import signal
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
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

APP_DIR = Path.home() / ".mio_antivirus"
CONFIG_FILE = APP_DIR / "config.json"
FEEDS_DIR = APP_DIR / "feeds"
QUARANTINE_DIR = APP_DIR / "quarantena"

APP_VERSION = "11.4"
CACHE_STAMP = "9.9"  # cambia solo se vanno ricontrollati tutti i file: non a ogni nuova versione
UPDATE_HOURS = 6  # ogni quante ore si cercano database, elenchi e regole nuove
UA = "MioAntivirus/" + APP_VERSION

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
        if item.suffix.lower() not in (".pyd", ".dll", ".exe") or not item.hash or item.hash.mode != "sha256":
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
                               if i.filename.startswith("yara_x/") and i.filename.endswith(".pyd")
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
    "auto_report": True,       # rilevamenti segnalati al creatore
    "report_notice": False,    # l'avviso e' comparso sullo schermo
    "report_answered": False,  # ... e hai premuto uno dei suoi tasti
    "report_backfill": False,  # messo in coda anche quello che c'era gia'
    "daily_notice": False,     # e' comparso l'avviso che parla anche del registro giornaliero
    "daily_answered": False,   # ... e hai premuto uno dei suoi tasti
    "daily_sent": "",          # giorno dell'ultima segnalazione automatica
    "last_update": ""          # ultimo aggiornamento completo riuscito
}


# ----------------------------------------------------------------- utilita'
class _On:
    """Opzione sempre attiva: nessuna casella da selezionare."""
    @staticmethod
    def get():
        return True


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


def system_summary():
    return (f"Mio Antivirus {APP_VERSION} | {platform.platform()} | Python {platform.python_version()} | "
            f"processori {os.cpu_count()} | RAM {total_ram_gb():.0f} GB | "
            f"motore: {'si' if find_clam_tool('clamd') else 'NO'} | scansione classica: "
            f"{'si' if find_clam_tool('clamscan') else 'NO'} | aggiornamento: "
            f"{'si' if find_clam_tool('freshclam') else 'NO'} | secondo motore: "
            f"{'si' if importlib.util.find_spec('yara_x') else 'NO'}"
            f"{'' if rules_current() else ' (senza regole)'} | "
            f"esclusione del motore in Windows: "
            f"{(exclusion_state() or 'non impostata') if exclusion_state() != 'assente' else 'non serve'} | "
            f"protezione in tempo reale secondo Windows: {realtime_protection() or 'non si sa'} | "
            f"aggiornamento del programma: {'attivo' if UPDATE_CONF.exists() else 'non configurato'}")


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
            "dalla firma", "Secondo motore:",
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
    parts = [["=== SISTEMA ===", system_summary()],
             ["=== AVVISI DEL MOTORE ==="] + (engine or ["nessuno"]),
             ["=== ULTIMA SCANSIONE ==="] + last_scan_summary(),
             ["=== OPERAZIONI ==="] + tail(APP_DIR / "debug.log", 400)]
    parts.insert(3, ["=== ULTIMA INSTALLAZIONE ==="] + tail(APP_DIR / "installazione.log", 15))
    head = "\n".join(clean(private("\n".join(p))) for p in parts[:4])
    body = clean(private("\n".join(parts[4][1:])))
    return head + "\n" + "=== OPERAZIONI (le piu' recenti) ===\n" + body[-max(2000, limit - len(head)):]


# "Invia segnalazione": quello che si invia arriva al creatore come risposta a un suo modulo online.
# Nel programma non c'e' nessuna chiave: per inviare basta l'indirizzo del modulo.
REPORT_FORM = "https://docs.google.com/forms/d/e/1FAIpQLSdmXSUcWeNIFtoVGUzAl8qiuuDzDwquixorU835KHsBsQ4-eA/"
REPORT_LOG_MAX = 26000  # con il messaggio si resta sotto il limite di una risposta del modulo (circa 32000)


REPORT_CLOSE_SECONDS = 10  # dopo l'invio la finestra si chiude da sola
REPORT_NOTICE = ("Per migliorare il programma, il creatore riceve da solo il registro una volta al giorno (senza "
                 "i nomi dei tuoi documenti) e l'impronta dei file sospetti. Nessun file viene mai inviato. Si "
                 "spegne anche in Strumenti.")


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
    # cancella le chiavi salvate da versioni precedenti: il programma non ne usa piu'
    old = [k for k in ("vt_api_key", "abuse_auth_key", "md_api_key", "vt_enabled", "vt_limit",
                       "keys_asked", "feeds_enabled", "auto_quarantine") if k in cfg]
    for k in old:
        del cfg[k]
    if old:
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
        candidates += [f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}", f"/usr/bin/{name}"]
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
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    m = re.match(SCRIPT_EXT_RE, cmd, re.I)
    return m.group(1) if m else cmd.split(" ")[0]


def autorun_files():
    """Programmi che si avviano da soli con Windows (chiavi Run/RunOnce del registro)."""
    out = []
    if os.name != "nt":
        return out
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
        dirs = [home / "Downloads", home / "Desktop", Path("/tmp"), home / ".config" / "autostart",
                home / "Library" / "LaunchAgents", Path("/Library/LaunchAgents")]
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
    return args


def is_skipped_dir(norm):
    """Cartelle che la scansione non attraversa: archivio componenti di Windows, cestino, ecc."""
    if os.path.basename(norm) in ("$recycle.bin", "system volume information"):
        return True
    if os.name == "nt":
        wsxs = os.path.normcase(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "WinSxS"))
        return norm == wsxs
    return norm in ("/proc", "/sys", "/dev", "/run")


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


# ----------------------------------------------------------------- falsi allarmi verificati dal creatore
# Un elenco di impronte firmato con la stessa chiave delle versioni: si scarica da solo, cosi' un falso
# allarme si corregge senza pubblicare una versione nuova.
SAFE_FILE = APP_DIR / "falsi_allarmi.json"
_safe_cache = {"mtime": None, "set": set()}


def read_safe_list(data, public_key):
    """(numero, impronte) di un elenco firmato; ValueError se non e' fatto bene o la firma non torna."""
    j = json.loads(data)
    number, hashes = int(j["numero"]), [str(h) for h in j["sha256"]]
    message = ("falsi-allarmi\n%d\n" % number + "\n".join(hashes)).encode()
    if not all(re.fullmatch("[0-9a-f]{64}", h) for h in hashes) or not signature_ok(message, j["firma"], public_key):
        raise ValueError("elenco dei falsi allarmi con firma non valida")
    return number, hashes


def verified_safe():
    """Impronte che il creatore ha controllato e trovato pulite."""
    try:
        mtime = SAFE_FILE.stat().st_mtime_ns
    except OSError:
        return set()
    if _safe_cache["mtime"] != mtime:
        try:
            conf = json.loads(UPDATE_CONF.read_text(encoding="utf-8"))
            _safe_cache["set"] = set(read_safe_list(SAFE_FILE.read_bytes(), conf["n"])[1])
        except Exception as e:
            debug(f"[falsi allarmi] elenco non usato: {e!r}")
            _safe_cache["set"] = set()
        _safe_cache["mtime"] = mtime
    return _safe_cache["set"]


def safe_hashes():
    """Tutto cio' che non va piu' segnalato: approvato da chi usa il computer o verificato dal creatore."""
    return allow_load() | verified_safe()


def fetch_safe_list():
    """Scarica l'elenco dei falsi allarmi se ce n'e' uno piu' nuovo. Ritorna le impronte aggiunte."""
    try:
        conf = json.loads(UPDATE_CONF.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    try:
        url = conf["url"].rsplit("/", 1)[0] + "/falsi_allarmi.json"
        if not url.startswith("https://"):
            raise ValueError("serve un indirizzo https")
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
            data = r.read(2 * 1024 * 1024)
        number, hashes = read_safe_list(data, conf["n"])
        try:
            have = read_safe_list(SAFE_FILE.read_bytes(), conf["n"])[0]
        except Exception:
            have = -1
        if number <= have:
            return set()
        before = set(verified_safe())
        write_atomic(SAFE_FILE, data)
        _safe_cache["mtime"] = None
        return set(hashes) - before
    except Exception as e:
        debug(f"[falsi allarmi] non scaricati: {e!r}")
        return set()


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

    def _start(self):
        proc = subprocess.Popen(helper_command("--motore2", str(RULES_FILE)), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                creationflags=NO_WINDOW | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))
        if self._answer(proc, 120).strip() != b"pronto":
            Engine.end_process(proc)
            raise RuntimeError("il secondo motore non si avvia")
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
                        give_up = self.failures >= 3
                    if give_up:  # le regole potrebbero essere rovinate: al prossimo aggiornamento le rifaccio
                        RULES_STAMP.unlink(missing_ok=True)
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
        return [rule_label(n) for n in out["r"]]

    def stop(self):
        with self.lock:
            self.stops += 1
            procs, self.procs = self.procs, set()
            self.free = queue.Queue()
        for p in procs:
            if isinstance(p, subprocess.Popen):
                Engine.end_process(p)


SCAN_LIMIT = 120  # secondi massimi di analisi per un singolo file
PARTIAL = "Heuristics.Limits.Exceeded"  # il motore non e' arrivato in fondo: non e' una minaccia


ARCHIVES_LIGHT = (".zip", ".jar", ".apk")  # si possono aprire e confrontare con gli elenchi senza il motore
ARRIVAL_PARTS = ("\\downloads\\", "\\desktop\\", "\\temp\\")


def from_outside(path):
    """True se il file sta dove di solito arrivano le cose nuove."""
    p = str(path).lower().replace("/", "\\")  # le finestre di scelta scrivono C:/... invece di C:\...
    return any(part in p for part in ARRIVAL_PARTS)


def is_heavy(path, size):
    """Archivi (anche piccoli, ma pieni di file) e file grandi: vanno per ultimi e pochi alla volta."""
    ext = os.path.splitext(path)[1].lower()
    return (ext in (".zip", ".jar", ".apk", ".7z", ".rar", ".iso", ".msi", ".cab") and size > 1024 * 1024) \
        or size > 20 * 1024 * 1024


def installed_software(path):
    """True per i file nelle cartelle dei programmi installati."""
    p = os.path.normcase(os.path.abspath(path))
    return any(root and p.startswith(os.path.normcase(root) + os.sep)
               for root in (os.environ.get(v) for v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")))


def scan_threads():
    """Meta' dei processori: la scansione va spedita ma il computer resta usabile."""
    return max(2, min(8, (os.cpu_count() or 4) * 2 // 3))


# ----------------------------------------------------------------- motore veloce (resta in memoria)
class Engine:
    """Avvia clamd una volta sola: carica il database e poi analizza piu' file insieme."""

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
                if self.use_log:
                    lines += [f'LogFile "{APP_DIR / "motore.log"}"', "LogFileMaxSize 1M", "LogTime yes"]
                db = Path(exe).parent / "database"
                if db.is_dir():
                    lines.append(f'DatabaseDirectory "{db}"')
                conf = APP_DIR / self.conf_name
                conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
                proc = self.proc = subprocess.Popen(
                    [exe, f"--config-file={conf}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    creationflags=NO_WINDOW | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))
                end = time.time() + 180
                while time.time() < end and proc.poll() is None and not self.stopped:
                    try:
                        if self.command(b"PING", timeout=2) == "PONG" and not self.stopped:
                            self.ready = True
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
            except Exception as e:
                debug(f"motore veloce: {e!r}")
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
    """File dentro la cartella di Windows (tranne Temp): non vengono mai spostati da soli."""
    if os.name != "nt":
        return False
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
        return json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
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
    out = ["RAPPORTO SCANSIONI - Mio Antivirus", ""]
    for e in reversed(entries):
        out.append(f"{e['date']}  {e['kind']}  ({e['target']})")
        if e["kind"] == "Aggiornamento":
            out += [f"  Durata: {fmt_time(e['seconds'])}", ""]
            continue
        out.append(f"  File controllati: {e['files']:,}  -  segnalati: {len(e['threats'])}  -  "
                   f"in quarantena: {e['quarantined']}  -  durata: {fmt_time(e['seconds'])}")
        for t in e["threats"]:
            out.append(f"    * {t['path']}  |  {t['detail']}  |  {t['status']}")
        out.append("")
    return "\n".join(out)


# ----------------------------------------------------------------- integrazione con Windows
INSTANCE_PORT = 47831  # serve ad avere una sola copia aperta e a passarle i file dal tasto destro


def register_windows():
    """Aggiunge la voce nel tasto destro e l'avvio con Windows (solo per l'utente corrente)."""
    if os.name != "nt":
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
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Scansiona con Mio Antivirus")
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


def make_tray(q):
    """Icona vicino all'orologio. Ritorna None se i componenti non sono disponibili."""
    try:
        import pystray
        from PIL import Image, ImageDraw
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.polygon([(32, 4), (58, 14), (54, 42), (32, 60), (10, 42), (6, 14)], fill=(34, 160, 90, 255))
        d.line([(20, 32), (29, 42), (45, 22)], fill=(255, 255, 255, 255), width=6)

        def cmd(name):
            return lambda *_: q.put(("cmd", name, None))
        menu = pystray.Menu(pystray.MenuItem("Apri", cmd("show"), default=True),
                            pystray.MenuItem("Scansione rapida", cmd("quick")),
                            pystray.MenuItem("Ferma scansione", cmd("stop")),
                            pystray.MenuItem("Esci", cmd("quit")))
        icon = pystray.Icon("MioAntivirus", img, "Mio Antivirus - protezione attiva", menu)
        icon.run_detached()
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
    import csv
    txt = run_ps("Get-Process | Where-Object { $_.Path } | Select-Object Id,ProcessName,Path | "
                 "ConvertTo-Csv -NoTypeInformation")
    return [(int(r["Id"]), r["ProcessName"], r["Path"]) for r in csv.DictReader(io.StringIO(txt))]


def security_checks():
    """Lista di (controllo, ok, dettaglio) sulle difese del computer."""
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
        return None


# ----------------------------------------------------------------- memoria del PC, tema, difese di Windows
def total_ram_gb():
    if os.name != "nt":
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
        return False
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
    return [("Chrome", home / ".config/google-chrome"), ("Edge", home / ".config/microsoft-edge")]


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
        items = [i for i in suspects_load() if i["path"] != str(path)]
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
DETECT_NOTICE_WAIT = 120   # secondi per spegnerlo, da quando compare l'avviso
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
    return "altro"


# un percorso: comincia con un disco, con ~ o con \\\\server (gli indirizzi https:// non lo sono)
_PATH_START = r"(?:(?<![A-Za-z])[A-Za-z]:(?!//)(?=[\\/])|~(?=[\\/])|(?<![\\\w~:])\\\\(?=\w))"
_QUOTED_PATH = re.compile(r"(?<=['\"])" + _PATH_START + r".*?(?=['\"](?:[\s,):\]]|$))")
_PLAIN_PATH = re.compile(_PATH_START + r".*?(?= ->| \u2192 |: |\"| \([^()\\/]*: |, (?:[A-Za-z]:|~)[\\/]|\s*$)")


def anonymous_path(path):
    """Di un percorso restano il genere di cartella e il tipo di file (il nome solo per programmi e librerie)."""
    low = path.replace("/", "\\").lower()
    bare = path.rstrip("\\/")
    name = re.split(r"[\\/]", bare)[-1]
    if "\\.mio_antivirus\\" in low or "\\mioantivirus\\" in low:
        return name  # file del programma stesso
    if not os.path.splitext(name)[1]:
        return f"<{shared_place(bare + chr(92))}>"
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


def detections_wanted():
    try:
        return bool(json.loads(CONFIG_FILE.read_text(encoding="utf-8")).get("auto_report", True))
    except (OSError, ValueError, AttributeError):
        return True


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
        if "eicar" in detail.lower() or not detections_wanted():
            return  # il file di prova non interessa a nessuno
        content = stored or path
        sha = hash_sha256(content)
        if sha in verified_safe():
            return
        size = os.path.getsize(content)
        with _detect_lock:
            waiting = detections_queue()
            first = next((r for r in waiting if r["chiave"] == "rilevato:" + sha), None)
            if kind == "utente" and first:  # non ancora partita: aggiungo li' cosa ne ha pensato chi usa il PC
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
    return head + f"schede: {len(records)}\n\n" + "\n---\n".join(blocks)


# ----------------------------------------------------------------- controlli automatici
AUTO_CHECKS = (("auto_download", "Controllo download", "acceso", "spento"),
               ("auto_programs", "Controllo programmi", "acceso", "spento"),
               ("auto_startup", "Guardia avvio", "accesa", "spenta"),
               ("auto_ext", "Guardia estensioni", "accesa", "spenta"),
               ("auto_usb", "Controllo chiavette", "acceso", "spento"),
               ("auto_weekly", "Scansione settimanale", "accesa", "spenta"))
AUTO_POLL = 5  # secondi tra un'occhiata e l'altra
AUTO_IDLE_STOP = 90  # il motore dei controlli automatici si spegne dopo questi secondi senza lavoro
WATCH_DEPTH = 5  # livelli di sottocartelle guardati
WATCH_EXT = HASH_EXT - {".dat", ".bin"}  # i file di dati cambiano di continuo (giochi, programmi)
DOC_EXT = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf"}  # senza macro


def watched_folders():
    """Download e Desktop, anche se Windows li ha spostati (per esempio in OneDrive)."""
    wanted = [Path.home() / "Downloads", Path.home() / "Desktop"]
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
    """Chiavette, schede e dischi USB collegati e leggibili (solo Windows)."""
    if os.name != "nt":
        return set()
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
        return 10 ** 6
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
        return False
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
        "Lavora con due motori: il primo confronta i file con le firme di virus noti, il secondo con regole che "
        "riconoscono le famiglie di virus da come sono costruiti, quindi anche diverse varianti nuove. In più "
        "confronta ogni programma con gli elenchi di impronte delle minacce.",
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
        "- Completa o di una cartella: controlla il percorso scelto, all'inizio il disco C:.",
        "- Dal tasto destro su un file, una cartella o un disco: \"Scansiona con Mio Antivirus\" (in Windows 11 "
        "sotto \"Mostra altre opzioni\").",
        "- Segnala anche i programmi potenzialmente indesiderati e i file con doppia estensione ingannevole.",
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
        "Si accendono e spengono uno per uno nella scheda Strumenti.",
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
        "cercano database, elenchi e regole nuove e si installa solo ciò che è cambiato; se stai usando il "
        "computer aspetta una pausa, al massimo un giorno.",
    ]),
    ("Quando lavora", [
        "Si avvia con Windows come icona vicino all'orologio; la finestra si apre solo se la apri tu.",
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
        "Falsi allarmi verificati: quando il creatore del programma controlla un file e lo trova pulito, lo "
        "aggiunge a un elenco firmato che il programma scarica da solo. Da quel momento non viene più segnalato; "
        "se era in quarantena lo trovi indicato come falso allarme e puoi ripristinarlo.",
        "Il secondo motore installato dal programma è riconosciuto come sicuro, finché è identico all'originale.",
    ]),
    ("File sospetti", [
        "I file segnalati ma non spostati restano nell'elenco File sospetti finché non decidi: segnarli come "
        "sicuri, metterli in quarantena o eliminarli. Nella Cronologia, doppio clic su una riga per vedere i "
        "file di quella scansione.",
    ]),
    ("Strumenti", [
        "- Controllo del PC: firewall, protezione di Windows, controllo account, aggiornamenti e file hosts.",
        "- Programmi all'avvio: tutto ciò che parte da solo (registro, cartella di avvio, attività pianificate "
        "non di Windows), quali voci sono firmate, con la possibilità di disattivarle e riattivarle.",
        "- Programmi in esecuzione: quali sono senza firma, con la possibilità di chiuderli o scansionarli.",
        "- Connessioni di rete: quali programmi stanno comunicando con internet e verso dove.",
        "- Estensioni del browser: cosa possono fare quelle installate.",
        "- Analizza un file: impronta, firma, esito dei controlli di un singolo file.",
        "- Prova l'antivirus: fa controllare al motore il file di prova standard, senza creare nessun file.",
        "- Pulizia: elimina i file temporanei vecchi di più di un giorno, dopo la tua conferma.",
        "- Protezione web: su richiesta usa un servizio pubblico di filtraggio che blocca i siti pericolosi noti.",
        "- Protezione cartelle: su richiesta attiva quella di Windows, che blocca le modifiche ai tuoi documenti "
        "da programmi sconosciuti. In quel caso anche la quarantena può non riuscire in quelle cartelle.",
    ]),
    ("Aggiornamenti e cronologia", [
        "Oltre al database del motore scarica firme aggiuntive da altri gruppi di sicurezza e le regole del "
        "secondo motore, provandole prima di usarle. "
        "Quando lo apri, il programma si aggiorna se l'ultimo aggiornamento ha più di sei ore. Aprendo la "
        "scheda Aggiornamenti (o premendo Aggiorna) per prima cosa cerca una versione nuova del programma: se "
        "c'è, la installa, si riavvia e solo dopo aggiorna firme, elenchi e regole. Se il server delle firme del motore mette in pausa i download, il programma lo "
        "dice, tiene quelle già scaricate e riprova più tardi da solo. Le informazioni arrivano da fonti "
        "pubbliche. In Cronologia, per ogni giorno, resta "
        "l'ultimo aggiornamento riuscito e l'eventuale ultimo non riuscito.",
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
        "e premi Invia. Il messaggio e il registro arrivano al creatore del programma, che li usa per correggerlo. "
        "Dopo l'invio compare il grazie e la finestra si chiude da sola dopo dieci secondi.",
        "Il nome utente di Windows viene cancellato dal testo, anche quando sta nel nome di una cartella o "
        "di un file; restano gli altri nomi di file e programmi.",
        "Rilevamenti segnalati in automatico: quando un file risulta sospetto o va in quarantena, o lo segni "
        "come sicuro, al creatore arriva una scheda con l'impronta del file, la dimensione, il nome (solo per "
        "programmi e librerie: degli altri file solo il tipo), il genere di cartella, il motore e il motivo, "
        "l'esito, la firma digitale e i nomi di prodotto e azienda scritti nel file. Il file non viene mai "
        "inviato, e nemmeno il percorso o il nome utente. Serve a correggere i falsi allarmi.",
        "Segnalazione del giorno: una volta al giorno, qualche minuto dopo l'avvio, al creatore arriva da "
        "solo anche il registro, per scoprire errori e problemi. In questo invio automatico i nomi dei "
        "documenti e delle cartelle vengono nascosti (restano il genere di cartella, il tipo di file e i nomi "
        "di programmi e librerie).",
        "La prima volta un avviso nella Home lo spiega: finché non è comparso non parte niente. Entrambi gli "
        "invii si spengono da lì o in Strumenti, \"Segnalazioni automatiche\".",
    ]),
    ("Privacy", [
        "Gli aggiornamenti vengono solo scaricati. Per riconoscere i file legittimi, l'impronta (non il file) dei "
        "soli file sospetti o analizzati può essere controllata in rete. Nessun file viene inviato. Cronologia, "
        "quarantena e impostazioni restano sul computer. Il registro esce dal computer se invii tu una "
        "segnalazione e, con le segnalazioni automatiche accese, una volta al giorno (senza i nomi dei "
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

# ----------------------------------------------------------------- GUI
class App(tk.Tk):
    def __init__(self, server=None, start_hidden=False, scan_target=None):
        super().__init__()
        if start_hidden:
            self.withdraw()  # subito, cosi' la finestra non compare mai
        self.title("Mio Antivirus")
        try:
            self.iconbitmap(default=str(BASE_FILE.with_name("icon.ico")))
        except Exception:
            pass
        self.geometry("1040x760")
        self.cfg = load_config()
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.worker = None
        self.worker_kind = ""  # "scansione" o "aggiornamento"
        self.server = server
        self.restart_to = None  # versione pronta per cui riavviarsi
        self._checking, self._checked_at = False, 0.0
        # aggiornamento chiesto (1: aperta la scheda, 2: tasto Aggiorna); da riprendere dopo il riavvio
        self._update_wanted = self._resume_update = 0
        self._daily_notice_at = 0.0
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
        self.firme, self.second = Firme(), SecondEngine()
        self.recheck = {}  # percorso -> (fonte, dettaglio) di cio' che una scansione fermata aveva gia' trovato
        self.hashed = set()  # programmi gia' confrontati con gli elenchi, in attesa che finisca lo schermo intero
        self.popups = []  # avvisi aperti in basso a destra
        self._sending, self._sent_at = False, 0.0  # "Invia segnalazione"
        # rilevamenti in automatico: un invio alla volta, l'attesa dopo un errore, quando e' comparso l'avviso
        self._reporting, self._report_wait, self._notice_at = False, 0.0, 0.0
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
        if start_hidden and not self.tray:
            self.iconify()  # senza l'icona vicino all'orologio resta nella barra delle applicazioni
        if scan_target:
            self.q.put(("cmd", "scan", scan_target))
        self.after(100, self.refresh_home)
        threading.Thread(target=self.auto_loop, daemon=True).start()
        threading.Thread(target=self.arrival_worker, daemon=True).start()
        threading.Thread(target=self.program_loop, daemon=True).start()
        threading.Thread(target=self.guard_loop, daemon=True).start()
        self.after(60000, self.auto_tick)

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
        st.configure(".", background=bg, foreground=fg, fieldbackground=panel, font=("Segoe UI", 10))
        st.configure("TNotebook", background=bg, borderwidth=0)
        st.configure("TNotebook.Tab", padding=(20, 9), background=tab, foreground=fg)
        st.map("TNotebook.Tab", background=[("selected", panel)], foreground=[("selected", accent)])
        st.map("TNotebook.Tab", padding=[("selected", (20, 9))], expand=[("selected", (0, 0, 0, 0))])
        st.configure("TButton", padding=(12, 6), background=panel, bordercolor=tab)
        st.map("TButton", background=[("active", tab)])
        st.configure("Treeview", rowheight=24, fieldbackground=panel, background=panel, foreground=fg)
        st.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
        st.configure("Horizontal.TProgressbar", background=accent, troughcolor=tab, thickness=18)

    def big_button(self, parent, text, command, row, col, color="#2563eb"):
        b = tk.Button(parent, text=text, command=command, font=("Segoe UI", 13, "bold"), bg=color, fg="white",
                      activebackground="#1e3a8a", activeforeground="white", relief="flat", cursor="hand2",
                      width=20, height=2, bd=0)
        b.grid(row=row, column=col, padx=10, pady=8)

    def build_home(self):
        home = ttk.Frame(self.nb)
        self.nb.insert(0, home, text="Home")
        self.nb.select(0)
        self.home_warning = False  # True quando la scritta in alto riguarda la protezione di Windows
        self.notice_box = None
        notice = self.cfg.get("auto_report", True) and not self.cfg.get("daily_answered")
        if notice:  # con l'avviso in cima gli altri spazi si stringono, cosi' ci sta tutto
            box = self.notice_box = tk.Frame(home, bg="#1d4ed8")
            box.pack(fill="x", padx=20, pady=(14, 0))
            ttk.Button(box, text="Non inviare", command=lambda: self.set_auto_report(False)).pack(
                side="right", padx=(4, 12))
            ttk.Button(box, text="Va bene", command=lambda: self.set_auto_report(True)).pack(side="right", padx=4)
            words = tk.Label(box, text=REPORT_NOTICE, font=("Segoe UI", 10), fg="white", bg="#1d4ed8",
                             justify="left", anchor="w", wraplength=600)
            words.pack(side="left", fill="x", expand=True, padx=12, pady=6)
            words.bind("<Configure>", lambda e: e.widget.config(wraplength=max(200, e.width - 8)))
        self.home_status = tk.Label(home, font=("Segoe UI", 26, "bold"), fg="white", bg="#16a34a",
                                    pady=10 if notice else 22)
        self.home_status.pack(fill="x", padx=20, pady=(10 if notice else 20, 0))
        self.home_sub = tk.Label(home, font=("Segoe UI", 11), fg="white", bg="#16a34a", pady=8)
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
        self.home_info = ttk.Label(home, justify="center")
        self.home_info.pack(pady=8)

    def go_scan(self, quick):
        self.nb.select(self.scan_tab)
        if not quick:
            self.path_var.set(DEFAULT_SCAN_PATH)
        self.start_scan(quick)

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
        if self.worker and self.worker.is_alive():
            self.nb.select(self.scan_tab if self.worker_kind == "scansione" else self.upd_tab)
        elif self.home_warning:
            try:
                os.startfile("windowsdefender:")  # la finestra Sicurezza di Windows
            except (AttributeError, OSError) as e:
                debug(f"apertura Sicurezza di Windows: {e}")
        elif suspects_load():
            self.open_suspects()

    def refresh_home(self):
        self.after(3000, self.refresh_home)  # subito: un errore non deve fermare l'aggiornamento
        self.paint_home()

    def paint_home(self):
        if (self.notice_box is not None and not (self.cfg.get("report_notice") and self.cfg.get("daily_notice"))
                and self.state() in ("normal", "zoomed") and self.notice_box.winfo_viewable()):
            if not self.cfg.get("report_notice"):
                self.cfg["report_notice"], self._notice_at = True, time.time()  # da qui si conta il tempo per dire no
            if not self.cfg.get("daily_notice"):
                self.cfg["daily_notice"], self._daily_notice_at = True, time.time()
            save_config(self.cfg)
        suspects = suspects_load()
        self.home_warning = False
        if not find_clam_tool("clamscan"):
            color, title, sub = "#dc2626", "Protezione incompleta", "Motore non trovato: rilancia l'installazione."
        elif self.worker and self.worker.is_alive():
            color = "#2563eb"
            if self.worker_kind == "scansione":
                title, sub = "Scansione in corso...", "Puoi seguirla nella sua scheda."
            else:
                title, sub = "Aggiornamenti in corso...", "Puoi seguirli nella sua scheda."
        elif self.restart_to:
            waiting = self.restart_blocked()
            color, title = "#2563eb", f"Nuova versione {self.restart_to}"
            sub = ("La installo e mi riavvio da solo: un attimo." if not waiting else
                   "Si installa da sola quando chiudi la finestra." if waiting == "risultati" else
                   "Si installa da sola appena finisce quello che stai facendo.")
        elif realtime_protection() == "problema":
            self.home_warning = True
            color, title, sub = "#dc2626", "Controlla la protezione", (
                "Windows segnala un problema con l'antivirus in tempo reale: clicca qui per aprire Sicurezza "
                "di Windows.")
        elif is_stale(self.cfg["last_freshclam"], 48):
            color, title, sub = "#d97706", "Aggiornamento necessario", "Premi Aggiorna."
        elif suspects:
            color, title, sub = "#d97706", "File da controllare", (f"{len(suspects)} file sospetti: clicca qui "
                                                                    "per vederli.")
        else:
            color, title, sub = "#16a34a", "\u2714  Sei protetto", "Esegui una scansione quando vuoi controllare il computer."
        self.home_status.config(text=title, bg=color)
        self.home_sub.config(text=sub, bg=color)
        ids = {f["id"] for f in self.active_feeds()}
        known = sum(n for i, n in list(self.cfg.get("feed_counts", {}).items()) if i in ids)
        off = [label.lower() for key, label, _, _ in AUTO_CHECKS if not self.cfg.get(key, True)]
        auto = (f"tutti i {len(AUTO_CHECKS)} controlli accesi" if not off else
                f"{len(AUTO_CHECKS) - len(off)} controlli su {len(AUTO_CHECKS)} accesi (spenti: {', '.join(off)})")
        self.home_info.config(text=f"Ultimo aggiornamento: {self.cfg['last_freshclam']}     "
                                   f"Ultima scansione rapida: {self.cfg['last_quick']}     "
                                   f"Minacce note negli elenchi: {known:,}\nIn automatico: {auto}"
                                   + (f"\nUltimo controllo automatico: {self.last_auto}" if self.last_auto else "")
                                   + (f"\nProgramma appena aggiornato alla versione {APP_VERSION}."
                                      if self.just_updated else ""))

    def build_history(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Cronologia")
        self.history_tab = tab
        cols = ("data", "tipo", "percorso", "file", "segnalati", "isolati", "durata")
        tv = ttk.Treeview(tab, columns=cols, show="headings")
        for c, w in zip(cols, (130, 110, 310, 80, 85, 70, 80)):
            tv.heading(c, text=c.capitalize())
            tv.column(c, width=w, anchor="w")
        tv.pack(fill="both", expand=True, padx=8, pady=8)
        self.history_tree = tv
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=8, pady=(0, 8))
        self.history_info = ttk.Label(row)
        self.history_info.pack(side="right")
        ttk.Button(row, text="Dettagli", command=self.history_details).pack(side="left", padx=(0, 8))
        tv.bind("<Double-1>", lambda _e: tv.selection() and self.history_details())
        ttk.Button(row, text="Salva rapporto...", command=self.save_report).pack(side="left")
        ttk.Button(row, text="Cancella cronologia", command=self.clear_history).pack(side="left", padx=8)
        self.refresh_history()

    def refresh_history(self):
        tv = self.history_tree
        tv.delete(*tv.get_children())
        self.history_rows = entries = history_load()
        for number, e in reversed(list(enumerate(entries))):
            update = e["kind"] == "Aggiornamento"
            tv.insert("", "end", iid=str(number), values=(e["date"], e["kind"], e["target"], f"{e['files']:,}",
                                         "-" if update else len(e["threats"]),
                                         "-" if update else e["quarantined"], fmt_time(e["seconds"])))
        today = [e for e in entries if e["kind"] == "Aggiornamento" and e["date"].startswith(time.strftime("%Y-%m-%d"))]
        self.history_info.config(text=f"Aggiornamenti di oggi: {sum(e.get('volte', 1) for e in today)}"
                                      + (f"  (ultimo alle {today[-1]['date'][-5:]})" if today else ""))

    def save_report(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="rapporto_antivirus.txt",
                                            filetypes=[("Testo", "*.txt")])
        if path:
            try:
                Path(path).write_text(report_text(history_load()), encoding="utf-8-sig")
            except OSError as e:
                messagebox.showerror("Rapporto", str(e))

    def clear_history(self):
        if messagebox.askyesno("Cronologia", "Cancellare tutta la cronologia?"):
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
        win.title("File sospetti")
        win.geometry("1040x440")
        self.susp_win = win
        ttk.Label(win, wraplength=1000, text="File segnalati che NON sono stati spostati. Decidi tu: se ti fidi "
                  "segnalalo come sicuro, altrimenti mettilo in quarantena o eliminalo.").pack(anchor="w", padx=8,
                                                                                          pady=8)
        cols = ("data", "file", "fonte", "rilevato", "motivo")
        row = ttk.Frame(win)
        row.pack(side="bottom", fill="x", padx=8, pady=8)
        tv = ttk.Treeview(win, columns=cols, show="headings", selectmode="extended")
        for c, w, t in zip(cols, (140, 390, 110, 220, 160),
                           ("Data", "File", "Fonte", "Cosa e' stato rilevato", "Perche' non isolato")):
            tv.heading(c, text=t)
            tv.column(c, width=w, anchor="w")
        tv.pack(fill="both", expand=True, padx=8)
        self.susp_tree = tv
        for text, action in (("E' sicuro", "safe"), ("Metti in quarantena", "quarantine"),
                             ("Elimina file", "delete"), ("Apri cartella", "folder")):
            ttk.Button(row, text=text, command=lambda a=action: self.suspect_action(a)).pack(side="left", padx=3)
        ttk.Button(row, text="Chiudi", command=win.destroy).pack(side="right")
        self.refresh_suspects()

    def refresh_suspects(self):
        items = suspects_load()
        self.btn_susp.config(text=f"File sospetti ({len(items)})")
        win = getattr(self, "susp_win", None)
        if win is None or not win.winfo_exists():
            return
        self.susp_tree.delete(*self.susp_tree.get_children())
        for n, i in enumerate(reversed(items)):
            self.susp_tree.insert("", "end", iid=str(n),
                                  values=(i["date"], i["path"], i["source"], i["detail"], i["note"]))

    def suspect_action(self, action):
        chosen = [self.susp_tree.item(i, "values") for i in self.susp_tree.selection()]
        if not chosen:
            messagebox.showinfo("File sospetti", "Seleziona prima un file.", parent=self.susp_win)
            return
        if action == "folder":
            folder = os.path.dirname(chosen[0][1])
            try:
                if os.name == "nt":
                    os.startfile(folder)
                else:
                    webbrowser.open(Path(folder).as_uri())
            except OSError as e:
                messagebox.showerror("Apri cartella", str(e), parent=self.susp_win)
            return
        question = {"safe": "Segnare come sicuri {} file? Non verranno piu' segnalati.",
                    "quarantine": "Mettere in quarantena {} file?",
                    "delete": "Eliminare DEFINITIVAMENTE {} file? Non si puo' annullare."}[action]
        if not messagebox.askyesno("Conferma", question.format(len(chosen)), parent=self.susp_win):
            return
        errors = []
        for _, path, source, detail, _ in chosen:
            path = str(path)
            try:
                if action == "safe":
                    allow_add(hash_sha256(path))
                    detection_add(path, source, detail, "segnato come sicuro da chi usa il computer", kind="utente")
                elif is_protected(path):
                    errors.append(f"{path}: e' un file di Windows, non lo tocco")
                    continue
                elif action == "quarantine":
                    status = self.try_quarantine(path, source, detail, count=False)
                    if status != "IN QUARANTENA":
                        errors.append(f"{path}: {status}")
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
                errors.append(f"{path}: {e.strerror or e}{hint}")
        debug(f"[sospetti] {action}: {len(chosen) - len(errors)} file, {len(errors)} errori")
        self.refresh_quar_count()
        if errors:
            messagebox.showwarning("File sospetti", "\n".join(errors), parent=self.susp_win)

    def history_details(self):
        sel = self.history_tree.selection()
        if not sel:
            messagebox.showinfo("Cronologia", "Seleziona prima una riga.")
            return
        entry = self.history_rows[int(sel[0])]
        win = tk.Toplevel(self)
        win.configure(bg=ttk.Style(self).lookup(".", "background"))
        win.title(f"{entry['kind']} del {entry['date']}")
        win.geometry("900x360")
        box = ScrolledText(win, wrap="word")
        box.pack(fill="both", expand=True, padx=8, pady=8)
        lines = [f"{entry['kind']}  -  {entry['date']}", f"Percorso: {entry['target']}", ""]
        if entry["kind"] != "Aggiornamento":
            lines += [f"* {t['path']}\n    rilevato: {t['detail']}\n    esito: {t['status']}"
                      for t in entry["threats"]] or ["Nessun file segnalato."]
        box.insert("end", "\n".join(lines))
        box.config(state="disabled")

    # ---- strumenti
    def build_tools(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Strumenti")
        self.tools_tab = tab
        for group in ((("Controllo del PC", "check"), ("Programmi all'avvio", "startup"),
                       ("Programmi in esecuzione", "proc"), ("Pulizia file temporanei", "temp")),
                      (("Analizza un file", "file"), ("Connessioni di rete", "net"),
                       ("Estensioni del browser", "ext")),
                      (("Protezione web", "web"), ("Protezione cartelle", "folders"), ("Prova l'antivirus", "prova"))):
            row = ttk.Frame(tab)
            row.pack(fill="x", padx=8, pady=(8, 0))
            for text, name in group:
                ttk.Button(row, text=text, command=lambda n=name: self.open_tool(n)).pack(side="left", padx=3)
        auto = ttk.Frame(tab)
        auto.pack(fill="x", padx=8, pady=(14, 8))
        ttk.Label(auto, text="In automatico (premi per cambiare):").grid(row=0, column=0, padx=3, sticky="w")
        self.auto_buttons = {}
        for n, (key, _label, _on, _off) in enumerate(AUTO_CHECKS):
            button = ttk.Button(auto, command=lambda k=key: self.toggle_auto(k), width=30)
            button.grid(row=n // 3, column=1 + n % 3, padx=3, pady=2, sticky="w")
            self.auto_buttons[key] = button
        self.report_toggle = ttk.Button(
            auto, command=lambda: self.set_auto_report(not self.cfg.get("auto_report", True)), width=30)
        n = len(AUTO_CHECKS)
        self.report_toggle.grid(row=n // 3, column=1 + n % 3, padx=3, pady=2, sticky="w")
        self.show_auto_state()
        self.tool_title = ttk.Label(tab, text="Scegli uno strumento.", font=("Segoe UI", 11, "bold"))
        self.tool_title.pack(anchor="w", padx=10)
        self.tool_tree = ttk.Treeview(tab, columns=("a", "b", "c", "d"), show="headings")
        self.tool_tree.pack(fill="both", expand=True, padx=8, pady=6)
        self.tool_actions = ttk.Frame(tab)
        self.tool_actions.pack(fill="x", padx=8, pady=(0, 8))
        self.tool_name, self.tool_rows, self.tool_busy = "", [], False

    def tool_columns(self, titles, widths):
        for c, t, w in zip(("a", "b", "c", "d"), titles, widths):
            self.tool_tree.heading(c, text=t)
            self.tool_tree.column(c, width=w, anchor="w")

    def open_tool(self, name):
        self.nb.select(self.tools_tab)
        debug(f"[strumento] {name}")
        if self.tool_busy:
            return
        if name not in ("temp", "file", "ext", "prova") and os.name != "nt":
            self.tool_title.config(text="Questo strumento funziona solo su Windows.")
            return
        target = None
        if name == "file":
            target = filedialog.askopenfilename(title="Scegli il file da analizzare")
            if not target:
                return
            target = clean_path(target)
        self.tool_name, self.tool_busy = name, True
        self.tool_tree.delete(*self.tool_tree.get_children())
        for w in self.tool_actions.winfo_children():
            w.destroy()
        self.tool_title.config(text="Avvio il motore e faccio la prova: può richiedere un minuto..."
                               if name == "prova" else "Controllo in corso, attendi...")

        def work():
            try:
                if name == "prova":
                    rows = [self.self_test()]
                elif name == "check":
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
        ttk.Button(self.tool_actions, text=text, command=command).pack(side="left", padx=3)

    def self_test(self):
        """Fa controllare al motore il file di prova standard, in memoria: la protezione di Windows non puo'
        prenderlo prima e sul computer non resta niente. Il nome trovato, "" se non lo riconosce, None se
        il motore non parte."""
        if not (self.engine and self.engine.start()):  # lo stesso motore di "Analizza un file"
            debug("[prova] motore non disponibile")
            return None
        found = self.engine.scan_bytes(TEST_FILE) or ""
        debug(f"[prova] file di prova: {found or 'NON riconosciuto'}")
        return found

    def tool_show(self, name, rows):
        self.tool_busy = False
        if rows is None:
            self.tool_title.config(text="Non sono riuscito a completare il controllo.")
            return
        self.tool_rows = rows
        tv = self.tool_tree
        sign = {True: "firmato", False: "NON firmato", None: "-"}
        if name == "prova":
            found = rows[0]
            if found:
                title, lines = "L'antivirus funziona.", [f"\u2714  Il motore ha riconosciuto il file di prova: {found}"]
            else:
                title = "Il motore non ha riconosciuto il file di prova."
                lines = ["Il motore non è partito." if found is None else "Il motore risponde, ma non lo riconosce.",
                         "Premi Aggiorna e riprova; se resta così, rilancia l'installazione."]
            lines += ["La prova non crea nessun file.",
                      "Se invece scarichi il file di prova da internet, di solito lo blocca per prima la protezione",
                      "di Windows: lo vedi in Sicurezza di Windows, nella Cronologia protezione."]
            self.tool_columns(("Cosa è successo", "", "", ""), (980, 10, 10, 10))
            for line in lines:
                tv.insert("", "end", values=(line, "", "", ""))
            self.tool_title.config(text=title)
        elif name == "check":
            self.tool_columns(("Controllo", "Esito", "Dettaglio", ""), (300, 90, 480, 10))
            for title, ok, detail in rows:
                tv.insert("", "end", values=(title, "\u2714 OK" if ok else "\u26a0 Attenzione", detail, ""))
            self.tool_title.config(text=f"Controllo del PC: {sum(not r[1] for r in rows)} punti da sistemare.")
        elif name == "startup":
            self.tool_columns(("Nome", "Stato", "Firma", "Percorso"), (220, 140, 100, 480))
            for i, (item, path, ok) in enumerate(rows):
                state = f"{'attivo' if item['active'] else 'disattivato'} ({item['where']})"
                tv.insert("", "end", iid=str(i), values=(item["name"], state, sign[ok], path))
            self.tool_title.config(text="Programmi che partono con Windows. Controlla quelli NON firmati.")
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
            tv.insert("", "end", values=(text, "ATTIVA" if on else "spenta", "", ""))
            self.tool_title.config(text=f"{what}: {'attiva' if on else 'spenta'}")
            self.tool_button("Disattiva" if on else "Attiva", lambda: self.toggle_shield(name, not on))
        elif name == "file":
            self.refresh_history()
            self.tool_columns(("Informazione", "Risultato", "", ""), (220, 760, 10, 10))
            for k, v in rows:
                tv.insert("", "end", values=(k, v, "", ""))
            self.tool_title.config(text="Analisi del file.")
        elif name == "ext":
            self.tool_columns(("Estensione", "Browser", "Rischio", "Cosa puo' fare"), (300, 90, 80, 500))
            for browser, n, risk, detail in rows:
                tv.insert("", "end", values=(n, browser, risk, detail))
            self.tool_title.config(text=f"{len(rows)} estensioni. Rimuovi dal browser quelle che non riconosci."
                                   if rows else "Nessuna estensione trovata.")
        elif name == "net":
            self.tool_columns(("Programma e indirizzo", "PID", "Firma", "Percorso"), (330, 70, 100, 440))
            for i, (pid, n, path, ok) in enumerate(sorted(rows, key=lambda r: r[3] is True)):
                tv.insert("", "end", iid=str(i), values=(n, pid, sign[ok], path))
            self.tool_title.config(text=f"{len(rows)} connessioni attive (in cima quelle di programmi senza firma).")
            self.tool_button("Termina", self.kill_selected)
            self.tool_button("Scansiona il file", self.scan_tool_selection)
        elif name == "proc":
            self.tool_columns(("Nome", "PID", "Firma", "Percorso"), (220, 70, 100, 550))
            for i, (pid, n, path, ok) in enumerate(sorted(rows, key=lambda r: (r[3] is True, r[1].lower()))):
                tv.insert("", "end", iid=str(i), values=(n, pid, sign[ok], path))
            self.tool_title.config(text="Programmi in esecuzione (in cima quelli senza firma valida).")
            self.tool_button("Termina", self.kill_selected)
            self.tool_button("Scansiona il file", self.scan_tool_selection)
        else:
            self.tool_columns(("File temporaneo", "Dimensione", "", ""), (700, 120, 10, 10))
            for path, size in sorted(rows, key=lambda r: -r[1])[:500]:
                tv.insert("", "end", values=(path, fmt_size(size), "", ""))
            self.tool_title.config(text=f"{len(rows):,} file temporanei piu' vecchi di un giorno: "
                                        f"{fmt_size(sum(r[1] for r in rows))} recuperabili.")
            if rows:
                self.tool_button("Elimina questi file temporanei", self.clean_temp)

    def toggle_shield(self, name, enable):
        question = ("Cambiare le impostazioni di rete?" if name == "web" else
                    "Cambiare la protezione delle cartelle di Windows?")
        if not messagebox.askyesno("Conferma", question + "\nWindows chiedera' il permesso di amministratore."):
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
        finally:
            self.q.put(("versione",))
        self.apply_safe(fetch_safe_list())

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

    # ---- rilevamenti segnalati in automatico
    def flush_detections(self):
        """Manda le schede in attesa: solo se l'invio e' acceso, l'avviso e' gia' comparso (con il tempo di
        spegnerlo) e non c'e' una scansione in corso."""
        if (self._reporting or not self.cfg.get("auto_report", True) or not self.cfg.get("report_notice")
                or time.time() - self._notice_at < DETECT_NOTICE_WAIT or time.time() < self._report_wait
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
                if self.cfg.get("auto_report", True):  # spento mentre preparavo: non parte niente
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
        """Una volta al giorno il registro parte da solo, se le segnalazioni automatiche sono accese e
        l'avviso e' comparso (con il tempo di spegnerle)."""
        if (self._reporting or self.cfg.get("daily_sent") == time.strftime("%Y-%m-%d")
                or not self.cfg.get("auto_report", True) or not self.cfg.get("daily_notice")
                or time.time() - self._daily_notice_at < DETECT_NOTICE_WAIT
                or time.time() - self.launched < DAILY_AFTER or time.time() < self._report_wait
                or (self.worker and self.worker.is_alive())):
            return
        self._reporting = True
        threading.Thread(target=self.send_daily, daemon=True).start()

    def send_daily(self):
        try:
            message = report_message("Segnalazione automatica del giorno.", report_log(anonymous_log))
            if self.cfg.get("auto_report", True):  # spente mentre preparavo: non parte niente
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

    def set_auto_report(self, on):
        """Dai tasti dell'avviso o da Strumenti: chi lo tocca l'avviso l'ha visto."""
        self.cfg.update(auto_report=on, report_notice=True, report_answered=True,
                        daily_notice=True, daily_answered=True)
        save_config(self.cfg)
        debug(f"[rilevamenti] invio automatico: {'acceso' if on else 'spento'}")
        if self.notice_box is not None:
            self.notice_box.destroy()
            self.notice_box = None
            self.home_status.config(pady=22)
            self.home_status.pack_configure(pady=(20, 0))
            self.home_grid.pack_configure(pady=24)
        self.show_auto_state()
        if on:
            self._notice_at = self._daily_notice_at = 0.0
            self.flush_detections()
        else:
            detections_clear()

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
            self.detail_lbl.config(text="Controllo se c'è una versione nuova del programma...")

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
                self.detail_lbl.config(text=text)
        elif wanted == 2:
            self.run_bg(self.task_update_all)
        elif not (self.worker and self.worker.is_alive()):
            if is_stale(self.cfg.get("last_update"), 0.25) or self.rules_missing():
                self.run_bg(self.task_update_all)
            else:
                self.pbar["value"] = 100
                self.pct_lbl.config(text="100%")
                self.detail_lbl.config(text="È tutto aggiornato: programma, firme ed elenchi (ultimo controllo "
                                            f"{self.cfg['last_update']}).")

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
                self.tray.notify(text, "Mio Antivirus")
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
        if os.name == "nt":
            rows.append(("Firma digitale", "valida" if is_signed(path) else "assente o non valida"))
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
                messagebox.showinfo("Avvio", "Questa voce serve alla protezione del programma.")
                continue
            chosen.append(item)
        if not chosen:
            return
        admin = any(i["where"] != "Utente" for i in chosen)
        if admin and not messagebox.askyesno("Avvio", "Alcune voci valgono per tutto il computer: Windows potrebbe "
                                             "chiedere il permesso di amministratore. Continuare?"):
            return
        self.tool_title.config(text="Un momento...")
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
                self.q.put(("notify", f"{item['name']} non partira' piu' con Windows."))

    def scan_tool_selection(self):
        paths = [self.tool_tree.item(i, "values")[3] for i in self.tool_tree.selection()]
        paths = [p for p in paths if os.path.isfile(p)]
        if paths:
            self.nb.select(self.scan_tab)
            self.start_scan(False, targets=paths, kind="Strumenti")

    def kill_selected(self):
        sel = self.tool_tree.selection()
        if not sel or not messagebox.askyesno("Termina", f"Chiudere {len(sel)} programmi? I dati non salvati "
                                              "andranno persi."):
            return
        for iid in sel:
            pid = int(self.tool_tree.item(iid, "values")[1])
            if pid == os.getpid():
                continue
            try:
                os.kill(pid, signal.SIGTERM)
                self.tool_tree.delete(iid)
            except OSError as e:
                messagebox.showerror("Termina", f"Non riesco a chiuderlo: {e}")

    def clean_temp(self):
        if not messagebox.askyesno("Pulizia", f"Eliminare {len(self.tool_rows):,} file temporanei?"):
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
        self.tool_title.config(text=f"Eliminati {done:,} file, liberati {fmt_size(freed)}.")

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

    def quit_app(self, restart=False):
        debug("--- CHIUSURA del programma ---")
        self.stop_event_watch.set()
        self.stop_event.set()
        for proc in (self.clam_proc, self.fresh_proc):
            Engine.end_process(proc)
        if self.engine:
            self.engine.stop()
        self.auto_engine.stop()
        self.second.stop()
        if restart:
            self.release_instance()
            try:
                # ridotta a icona o chiusa vicino all'orologio: resta li', non ricompare sopra il resto
                child = start_again(["--tray"] if self.hidden or self.state() == "iconic" else [])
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
        nb.add(scan, text="Scansione")
        self.scan_tab = scan
        top = ttk.Frame(scan)
        top.pack(fill="x", pady=6)
        self.path_var = tk.StringVar(value=DEFAULT_SCAN_PATH)
        ttk.Entry(top, textvariable=self.path_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(top, text="Sfoglia...", command=self.browse).pack(side="left")

        btns = ttk.Frame(scan)
        btns.pack(fill="x", pady=6)
        self.btn_quick = ttk.Button(btns, text="Scansione rapida", command=lambda: self.start_scan(True))
        self.btn_quick.pack(side="left", padx=2)
        self.btn_scan = ttk.Button(btns, text="Scansione completa (percorso sopra)",
                                   command=lambda: self.start_scan(False))
        self.btn_scan.pack(side="left", padx=2)
        self.btn_stop = ttk.Button(btns, text="Ferma", command=self.stop_scan, state="disabled")
        self.btn_stop.pack(side="left", padx=2)
        qrow = ttk.Frame(scan)
        qrow.pack(fill="x", pady=(0, 6))
        self.btn_quar = ttk.Button(qrow, text="Quarantena (0)", command=self.open_quarantine)
        self.btn_quar.pack(side="left", padx=2)
        self.btn_susp = ttk.Button(qrow, text="File sospetti (0)", command=self.open_suspects)
        self.btn_susp.pack(side="left", padx=2)
        ttk.Button(qrow, text="Segna come sicuro", command=self.mark_safe).pack(side="left", padx=2)
        ttk.Button(qrow, text="Sposta in quarantena i selezionati", command=self.quarantine).pack(side="left", padx=2)

        ttk.Label(scan, foreground="gray", text="La scansione rapida controlla Download, Desktop, cartelle "
                  "temporanee, AppData, avvio automatico e programmi in esecuzione.").pack(anchor="w")

        pbf = ttk.Frame(scan)
        pbf.pack(fill="x", pady=(8, 0))
        self.sbar = ttk.Progressbar(pbf, orient="horizontal", mode="determinate", maximum=100)
        self.sbar.pack(side="left", fill="x", expand=True)
        self.spct = ttk.Label(pbf, text="0%", width=5, anchor="e", font=("Segoe UI", 13, "bold"))
        self.spct.pack(side="left", padx=(8, 0))
        self.progress = ttk.Label(scan, text="Pronto.")
        self.progress.pack(anchor="w", pady=(2, 4))

        cols = ("fonte", "file", "dettaglio", "stato")
        self.tree = ttk.Treeview(scan, columns=cols, show="headings", height=9, selectmode="extended")
        for c, w in zip(cols, (140, 400, 230, 230)):
            self.tree.heading(c, text=c.capitalize())
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(fill="x", pady=4)

        self.log_box = ScrolledText(scan, height=14, state="disabled")
        self.log_box.pack(fill="both", expand=True, pady=4)

        # ---------- Aggiornamenti
        upd = ttk.Frame(nb)
        nb.add(upd, text="Aggiornamenti")
        self.upd_tab = upd
        self.status_lbl = ttk.Label(upd, justify="left")
        self.status_lbl.pack(anchor="w", pady=10, padx=6)

        row = ttk.Frame(upd)
        row.pack(fill="x", padx=6, pady=8)
        ttk.Button(row, text="Aggiorna", command=self.manual_update).pack(side="left", padx=2)
        ttk.Button(row, text="Annulla", command=self.stop_scan).pack(side="left", padx=8)

        prog = ttk.LabelFrame(upd, text="Avanzamento")
        prog.pack(fill="x", padx=6, pady=6)
        self.pbar = ttk.Progressbar(prog, orient="horizontal", mode="determinate", maximum=100)
        self.pbar.pack(fill="x", padx=8, pady=(10, 4))
        self.pct_lbl = ttk.Label(prog, text="0%", font=("Segoe UI", 16, "bold"))
        self.pct_lbl.pack(pady=2)
        self.detail_lbl = ttk.Label(prog, text="Nessun aggiornamento in corso.", justify="center",
                                    wraplength=900)
        self.detail_lbl.pack(pady=(0, 10))

        self.upd_log = ScrolledText(upd, height=10, state="disabled")
        self.upd_log.pack(fill="both", expand=True, padx=6, pady=4)

    def build_info(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text="Info")
        footer = ttk.Frame(f)
        footer.pack(side="bottom", fill="x")
        ttk.Separator(footer, orient="horizontal").pack(fill="x", pady=(6, 4))
        ttk.Label(footer, text=f"Mio Antivirus v{APP_VERSION}   -   Creatore del programma: CyberLexxio",
                  font=("Segoe UI", 10, "bold")).pack(pady=4)
        row = ttk.Frame(footer)
        row.pack(pady=(0, 6))
        ttk.Button(row, text="Invia segnalazione", command=self.open_send_window).pack(side="left", padx=4)
        ttk.Button(row, text="Apri il registro", command=self.open_report).pack(side="left", padx=4)
        sb = ttk.Scrollbar(f, orient="vertical")
        box = tk.Text(f, wrap="word", relief="flat", padx=12, pady=8, font=("Segoe UI", 10),
                      cursor="arrow", yscrollcommand=sb.set)
        sb.config(command=box.yview)
        sb.pack(side="right", fill="y")
        box.pack(fill="both", expand=True)
        box.tag_configure("h", font=("Segoe UI", 12, "bold"), spacing1=12, spacing3=4)
        box.tag_configure("b", lmargin1=16, lmargin2=30, spacing3=2)
        box.tag_configure("p", spacing3=4)
        for title, paras in INFO_SECTIONS:
            box.insert("end", title + "\n", "h")
            for para in paras:
                if para.startswith("- "):
                    box.insert("end", "\u2022 " + para[2:] + "\n", "b")
                else:
                    box.insert("end", para + "\n", "p")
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
        win.title("Invia segnalazione")
        win.geometry("900x620")
        win.minsize(900, 460)
        self.send_win = win
        ttk.Label(win, text="Cosa non va? Scrivi cosa stavi facendo e cosa è successo.").pack(
            anchor="w", padx=10, pady=(10, 4))
        self.send_problem = tk.Text(win, height=5, wrap="word", font=("Segoe UI", 10), relief="solid",
                                    borderwidth=1, undo=True)
        self.send_problem.pack(fill="x", padx=10)
        ttk.Label(win, wraplength=870, text="Insieme al tuo messaggio, al creatore del programma arriva il registro "
                  "qui sotto, tramite un servizio online. Non parte nessun file, ma nel registro ci sono nomi di "
                  "file e di programmi: dagli un'occhiata.").pack(anchor="w", padx=10, pady=(10, 4))
        row = ttk.Frame(win)
        row.pack(side="bottom", fill="x", padx=10, pady=10)
        self.send_status = ttk.Label(win, wraplength=870, text="")
        self.send_status.pack(side="bottom", anchor="w", padx=10, pady=(6, 0))
        box = ScrolledText(win, height=8, wrap="word", font=("Consolas", 9))
        box.pack(fill="both", expand=True, padx=10)
        box.insert("end", self.send_log)
        box.config(state="disabled")
        self.send_button = ttk.Button(row, text="Invia", command=self.send_now)
        self.send_button.pack(side="left")
        ttk.Button(row, text="Copia", command=self.send_copy).pack(side="left", padx=8)
        ttk.Button(row, text="Chiudi", command=win.destroy).pack(side="right")
        self.send_problem.focus_set()

    def send_now(self):
        if self._sending:
            self.send_status.config(text="Invio in corso...")
            return
        if time.time() - self._sent_at < 60:
            self.send_status.config(text="Hai appena inviato una segnalazione: aspetta un minuto.")
            return
        problem = self.send_problem.get("1.0", "end").strip()
        if not problem and not messagebox.askyesno(
                "Invia segnalazione", "Non hai scritto cosa non va. Inviare solo il registro?", parent=self.send_win):
            return
        self._sending = True
        self.send_button.config(state="disabled")
        self.send_status.config(text="Invio in corso...")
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
        self.send_status.config(text=f"Non inviata: {error}. Riprova più tardi, oppure premi Copia."
                                if error else "Segnalazione inviata, grazie!")
        if not error:
            self.thank_and_close(win)

    def thank_and_close(self, win):
        """Il grazie ben in vista, con il conto alla rovescia, al posto del modulo."""
        win.sent = True
        cover = ttk.Frame(win)
        cover.place(x=0, y=0, relwidth=1, relheight=1)
        box = ttk.Frame(cover)
        box.place(relx=0.5, rely=0.45, anchor="center")
        ttk.Label(box, text="\u2714  Segnalazione inviata, grazie!", font=("Segoe UI", 20, "bold")).pack()
        left = ttk.Label(box, font=("Segoe UI", 11))
        left.pack(pady=(12, 16))
        ttk.Button(box, text="Chiudi ora", command=win.destroy).pack()
        self.count_down(win, left, REPORT_CLOSE_SECONDS)

    def count_down(self, win, label, seconds):
        if not win.winfo_exists():
            return  # chiusa prima a mano
        if seconds <= 0:
            win.destroy()
            return
        label.config(text=f"Questa finestra si chiude tra {seconds} second{'o' if seconds == 1 else 'i'}.")
        self.after(1000, self.count_down, win, label, seconds - 1)

    def send_copy(self):
        self.clipboard_clear()
        self.clipboard_append(report_message(self.send_problem.get("1.0", "end").strip(), self.send_log))
        self.send_status.config(text="Copiato: puoi incollarlo in un messaggio con Ctrl+V.")

    def open_report(self):
        path = APP_DIR / "registro_assistenza.txt"
        try:
            path.write_text(support_report(), encoding="utf-8-sig")
            if os.name == "nt":
                os.startfile(path)
            else:
                webbrowser.open(path.as_uri())
        except OSError as e:
            messagebox.showerror("Registro", str(e))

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
        second = ("non installato (rilancia l'installazione)" if not self.second.installed() else
                  "pronto" if rules_current() else "arriva con il prossimo aggiornamento")
        lines = [f"Motore antivirus: {'pronto' if clam else 'non trovato (rilancia l' + chr(39) + 'installazione)'}",
                 f"Secondo motore: {second}",
                 f"Programma: versione {APP_VERSION}"
                 + (" - si aggiorna da solo" if UPDATE_CONF.exists() else ""),
                 f"Ultimo aggiornamento del motore: {self.cfg['last_freshclam']}",
                 f"Minacce note negli elenchi: {known:,}"]
        excluded = exclusion_state()
        if exclusion_needed(excluded):
            lines.append("Doppio controllo di Windows sui file letti dal motore: "
                         + ("tolto" if excluded == "si" else "ancora attivo (l'installazione non è riuscita a toglierlo)"))
        self.status_lbl.config(text="\n".join(lines))

    def preload_engine(self):
        if self.engine and not self.light and not self.hidden:
            threading.Thread(target=self.engine.start, daemon=True).start()

    def startup_tasks(self):
        canary_remove()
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
        return self.second.installed() and not rules_current()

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
        if not self.tray:
            self.quit_app()
            return
        self.withdraw()
        self.hidden = True
        self._ran_scan = False  # i risultati li hai visti: un riavvio non ti toglie piu' nulla
        if self.engine and not (self.worker and self.worker.is_alive()):
            threading.Thread(target=self.engine.stop, daemon=True).start()  # libera la memoria
            threading.Thread(target=self.second.stop, daemon=True).start()
            self.index = None
        if not self.cfg["tray_hint"]:
            self.cfg["tray_hint"] = True
            save_config(self.cfg)
            try:
                self.tray.notify("La protezione resta attiva. Per chiudere: tasto destro sull'icona, Esci.",
                                 "Mio Antivirus")
            except Exception:
                pass

    def run_bg(self, fn, *args):
        if self.worker and self.worker.is_alive():
            messagebox.showwarning("Occupato", "C'e' gia' un'operazione in corso.")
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
            self.tree.insert("", "end", values=msg[1:])
        elif kind == "progress":
            self.progress.config(text=msg[1])
        elif kind == "quarcount":
            self.refresh_quar_count()
        elif kind == "notify":
            self.after(10, self.notify, msg[1])
        elif kind == "usb":
            self.after(10, self.usb_prompt, msg[1])
        elif kind == "checked":
            self.last_auto = f"{msg[1]} (ore {time.strftime('%H:%M')})"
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
            self.progress.config(text=text)
        elif kind == "setstatus":
            for item in self.tree.get_children():
                if self.tree.item(item, "values")[1] == msg[1]:
                    self.tree.set(item, "stato", msg[2])
        elif kind == "cmd":
            self.after(10, self.handle_cmd, msg[1], msg[2])
        elif kind == "tool":
            self.tool_show(msg[1], msg[2])
        elif kind == "sdetail":
            self.progress.config(text=msg[1])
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
            self.detail_lbl.config(text=text)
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
            self.btn_stop.config(state="disabled")
            self.refresh_status()
            self.refresh_history()
            if self.hidden:  # nessuno sta guardando i risultati (restano nella Cronologia)
                self._ran_scan = False
            self.paint_home()

    # ---- aggiornamenti
    def task_freshclam(self, step=""):
        fresh = find_clam_tool("freshclam")
        if not fresh:
            self.ulog("Motore antivirus non trovato: rilancia l'installazione.")
            return
        self.ulog("Aggiorno il motore antivirus...")
        self.pbar_set(None, f"{step}Avvio dell'aggiornamento...")
        try:
            proc = subprocess.Popen([fresh, "--show-progress"], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
        except Exception as e:
            debug(f"avvio aggiornamento motore: {e}")
            self.ulog("Impossibile avviare l'aggiornamento del motore.")
            return
        self.fresh_proc = proc
        state = {"file": None, "t0": time.time(), "logged": set(), "n": 0, "pausa": None}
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
                    self.handle_fresh_line(line, state, step)
            else:
                buf += ch
        proc.wait()
        if self.stop_event.is_set():
            self.ulog("Aggiornamento interrotto.")
            return
        if state["pausa"] is not None:
            self.fresh_blocked(state["pausa"], step)
        elif proc.returncode == 0:
            self.cfg["fresh_pause"] = 0
            self.cfg["last_freshclam"] = time.strftime("%Y-%m-%d %H:%M")
            save_config(self.cfg)
            self._upd["motore"] = True
            self.pbar_set(100, f"{step}Motore antivirus aggiornato.")
            self.ulog("Motore antivirus aggiornato.")
        else:
            self.ulog("Aggiornamento del motore non riuscito: controlla la connessione a internet. "
                      "Se continua, rilancia l'installazione.")

    def handle_fresh_line(self, line, state, step):
        if "ETA:" not in line and not line.startswith(("Time:", "[")):
            debug(line)  # il testo originale va solo nel file di assistenza
        # il server puo' mettere in pausa i download di questo computer, e il motore in quel caso
        # puo' uscire senza errori anche se non ha scaricato niente
        pause = re.search(r"cool-down until after:\s*(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)", line)
        if pause:
            state["pausa"] = tuple(map(int, pause.groups()))  # anno, mese, giorno, ora, minuti, secondi
        elif state.get("pausa") is None and re.search(r"error code (429|403)", line):
            state["pausa"] = ()
        fm = re.search(r"([\w.\-]+\.(?:cvd|cld|cdiff))", line, re.I)
        if fm and fm.group(1) != state["file"]:
            state["file"] = fm.group(1)
            state["t0"] = time.time()
        pm = re.search(r"(\d{1,3})\s*%", line)
        if pm:
            pct = min(100, int(pm.group(1)))
            elapsed = time.time() - state["t0"]
            eta = (elapsed / pct * (100 - pct)) if pct >= 3 and elapsed > 1 else None
            self.pbar_set(pct, f"{step}Scarico l'aggiornamento: {pct}% - tempo rimasto circa {fmt_time(eta)}")
            name = state["file"] or "?"
            if pct == 100 and name not in state["logged"]:
                state["logged"].add(name)
                state["n"] += 1
                self.ulog(f"Parte {state['n']} scaricata.")

    def fresh_blocked(self, date_parts, step=""):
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
        self.pbar_set(100, f"{step}Il server delle firme è in pausa: riprovo più tardi.")
        self.ulog(f"Firme del motore NON aggiornate: il server ha messo in pausa i download fino alle {when}. "
                  + ("Per ora restano quelle già scaricate" if engine_has_signatures() else
                     "Non ci sono ancora: intanto il controllo usa gli elenchi")
                  + "; riprovo da solo dopo.")

    def task_signatures(self, step_prefix=""):
        db_dir = engine_db_dir()
        if not db_dir:
            self.ulog("Cartella del motore non trovata: salto le firme aggiuntive.")
            return
        ok, total = 0, len(SIG_FEEDS)
        for i, (name, url) in enumerate(SIG_FEEDS, 1):
            if self.stop_event.is_set():
                return
            label = f"{step_prefix}Firme aggiuntive {i}/{total}"
            self.pbar_set(i * 100 / total, label)
            try:
                data, version = fetch_changed(url, (db_dir / name).exists(), lambda *a: None, self.stop_event)
                if data is None:
                    ok += 1
                    self.ulog(f"Firme aggiuntive {i}/{total}: già aggiornate.")
                    continue
                count = install_signature(name, data, db_dir)
                version_save(url, version)
                ok += 1
                self.ulog(f"Firme aggiuntive {i}/{total}: {count:,} installate.")
            except Exception as e:
                if self.stop_event.is_set():
                    return
                debug(f"firme {name}: {e!r}")
                self.ulog(f"Firme aggiuntive {i}/{total}: non disponibili ora, restano quelle precedenti.")
        self._upd["firme"] = f"{ok} su {total}"

    def task_feeds(self, step_prefix=""):
        feeds = self.active_feeds()
        feeds = [f for f in feeds if f.get("url")]
        total_n = len(feeds)
        ok = 0
        self._upd["totale"] = total_n
        for i, feed in enumerate(feeds, 1):
            if self.stop_event.is_set():
                self.ulog("Aggiornamento interrotto.")
                return
            label = f"{step_prefix}Elenco {i}/{total_n}: "
            self.ulog(f"Scarico l'elenco {i}/{total_n}...")
            self.pbar_set(0, label + "connessione...")
            last = {"t": 0.0}

            def pcb(done, total, speed, eta, label=label):
                now = time.time()
                if now - last["t"] < 0.15 and eta != 0:
                    return
                last["t"] = now
                if total:
                    pct = min(100, done * 100 / total)
                    self.pbar_set(pct, f"{label}{done / 1e6:.1f} / {total / 1e6:.1f} MB - {pct:.0f}% - "
                                       f"{speed / 1e6:.2f} MB/s - tempo rimasto {fmt_time(eta)}")
                else:
                    self.pbar_set(None, f"{label}{done / 1e6:.1f} MB scaricati ({speed / 1e6:.2f} MB/s)")
            try:
                n = update_feed(feed, None, pcb, self.stop_event)
                self.cfg["feed_updated"][feed["id"]] = time.strftime("%Y-%m-%d %H:%M")
                if n is None:
                    self.ulog(f"Elenco {i}/{total_n}: già aggiornato.")
                else:
                    self.cfg.setdefault("feed_counts", {})[feed["id"]] = n
                    self._upd["elenchi_nuovi"] = True
                    self.ulog(f"Elenco {i}/{total_n} aggiornato: {n:,} minacce note.")
                save_config(self.cfg)
                ok += 1
                self._upd["ok"] = ok
            except Exception as e:
                if self.stop_event.is_set():
                    self.ulog("Aggiornamento interrotto.")
                    return
                code = getattr(e, "code", None)
                debug(f"{feed['id']}: {e!r}")
                if isinstance(getattr(e, "reason", None), socket.gaierror):
                    self.ulog("Nessuna connessione a internet: restano gli elenchi precedenti. Riprova piu' tardi.")
                    self.pbar_set(0, "Nessuna connessione a internet.")
                    return
                self.ulog(f"Elenco {i}/{total_n}: non disponibile al momento"
                          f"{f' (errore {code})' if code else ''}, resta quello precedente.")
        self.pbar_set(100, f"Aggiornamento completato: {ok} elenchi su {total_n}.")

    def task_rules(self, step_prefix=""):
        """Regole del secondo motore: scaricate solo se nuove, preparate e provate in un processo a parte."""
        if not self.second.installed():
            self.ulog("Secondo motore non installato: rilancia l'installazione per aggiungerlo.")
            return
        label = f"{step_prefix}Regole del secondo motore: "
        self.pbar_set(None, label + "controllo...")

        def pcb(done, total, speed, eta):
            self.pbar_set(done * 100 / total if total else None, f"{label}{done / 1e6:.1f} MB scaricati")
        try:
            data, version = fetch_patient(
                RULES_URL, rules_current(), pcb, self.stop_event,
                lambda: self.pbar_set(None, label + "la rete non risponde, riprovo..."))
            if data is None:
                self.ulog("Regole del secondo motore: già aggiornate.")
                self.pbar_set(100, label + "già aggiornate.")
                self._upd["regole"] = "aggiornate"
                return
            self.pbar_set(None, label + "preparazione (qualche secondo)...")
            r = subprocess.run(helper_command("--compila-regole", str(RULES_FILE)), input=data,
                               capture_output=True, timeout=600, creationflags=NO_WINDOW)
            if r.returncode != 0:
                raise RuntimeError(f"codice {r.returncode} {r.stderr.decode('utf-8', 'replace')[-400:]}")
            version_save(RULES_URL, version)
            self.second.stop()  # al prossimo controllo carica le regole nuove
            self.second.failures = 0
            count = int(r.stdout.split()[-1])
            self._upd["regole"] = f"{count:,}"
            self.ulog(f"Regole del secondo motore: {count:,} installate.")
            self.pbar_set(100, label + f"{count:,} installate.")
        except Exception as e:
            if self.stop_event.is_set():
                return
            debug(f"regole del secondo motore: {e!r} ({getattr(e, 'host', '-')})")
            self.ulog("Regole del secondo motore: non disponibili ora, "
                      + ("restano quelle precedenti." if rules_current() else "riprovo più tardi."))
            self.pbar_set(100, label + "non scaricate.")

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
                target=(f"motore {'aggiornato' if u['motore'] else 'NON aggiornato'}"
                        + (" (server delle firme in pausa)" if u.get("pausa") else "") + ", "
                        f"firme aggiuntive {u['firme']}, {u['ok']} elenchi su {u['totale']} controllati, "
                        f"regole {u['regole']}" + (" (interrotto)" if self.stop_event.is_set() else "")
                        + (f" - {times} volte oggi" if times > 1 else "")),
                files=u["ok"], threats=[], quarantined=0, seconds=int(time.time() - started),
                riuscito=good, volte=times), replace=same)
            if not self.stop_event.is_set() and u["ok"] and (u["motore"] or fresh_paused(self.cfg)):
                self.cfg["last_update"] = time.strftime("%Y-%m-%d %H:%M")
                save_config(self.cfg)
            self._update_summary(u, good)

    def _update_summary(self, u, good):
        """L'ultima parola alla barra: senza, resterebbe scritto il passo che era in corso."""
        if self.stop_event.is_set():
            self.pbar_set(0, "Aggiornamento interrotto.")
            return
        rules = self.second.installed()
        complete = good and not (rules and u["regole"] == "non scaricate")
        engine = (f"Firme del motore in pausa fino alle {u['pausa']}" if u.get("pausa") else
                  f"Motore {'aggiornato' if u['motore'] else 'NON aggiornato'}")
        self.pbar_set(100, ("Aggiornamento completato." if complete else
                            "Aggiornamento finito, ma non tutto è stato scaricato: guarda il riquadro qui sotto.")
                      + f"\n{engine} - elenchi {u['ok']} su {u['totale']}"
                      + (f" - regole del secondo motore: {u['regole']}" if rules else ""))

    def _update_all(self):
        before = database_state()
        self.task_freshclam("Passo 1: ")
        if self.stop_event.is_set():
            return
        self.task_signatures("Passo 2: ")
        if self.stop_event.is_set():
            return
        self.task_feeds("Passo 3: ")
        if self._upd.get("elenchi_nuovi"):
            self.index = None  # ricarico gli elenchi alla prossima scansione
        if self.stop_event.is_set():
            return
        self.task_rules("Passo 4: ")
        if self.engine and database_state() != before:
            self.engine.reload()
        if not self.stop_event.is_set():
            self.ulog("Aggiornamento completato.")

    # ---- scansione
    def start_scan(self, quick=False, targets=None, kind=None):
        folder = targets
        if not quick and not targets:
            folder = clean_path(self.path_var.get())  # accetta anche i percorsi incollati tra virgolette
            if not folder or not os.path.exists(folder):
                messagebox.showerror("Errore", "Percorso non valido.")
                return
            self.path_var.set(folder)
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("Occupato", "C'e' gia' un'operazione in corso. Attendi che finisca oppure fermala "
                                "(Ferma nella scheda Scansione, Annulla nella scheda Aggiornamenti).")
            return
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.stop_event.clear()
        self.btn_scan.config(state="disabled")
        self.btn_quick.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.sbar["value"] = 0
        self.spct.config(text="0%")
        self.progress.config(text="Avvio...")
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
        self.progress.config(text="Arresto in corso...")
        self.log("Arresto della scansione...")
        threading.Thread(target=self.second.stop, daemon=True).start()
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
        if detail.startswith(("Heuristics.Broken", "Heuristics.Limits", "Heuristics.Encrypted")):
            return "ignora", "solo un'anomalia del file"
        if source == "Controllo nomi":
            return "segnala", "nome ingannevole"
        if "eicar" in detail.lower():
            return ("segnala", "file di Windows") if is_protected(path) else ("isola", "")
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
            return ("segnala", "file di Windows") if official else ("ignora", "file di Windows")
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
            spent = dict(motore=0.0, impronte=0.0, archivi=0.0, firme=0.0, secondo=0.0)
            second = self.second if self.second.available() else None
            second_errors = []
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
            state = dict(done=0, skipped=0, total=None, current="", partial=0, heavy=0, ms=0, second=0, signed=0)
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

            def check(path, size):
                st = os.stat(path)
                key = (st.st_size, st.st_mtime_ns, change_time(path, st)) if cache else None
                ext = os.path.splitext(path)[1].lower()
                listable = ext in HASH_EXT and size <= HASH_MAX_SIZE
                if cache:
                    old = cache.unchanged(path, key)
                    if old and not (listable and any(h in index for h in old)):
                        second_check(path, size, old[2])  # gia' pulito per gli altri: passa solo il nuovo motore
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
                                            detail=f"Impronta nota: {h[:16]}...",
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
                        self.arrivals.put(("edit" if path in watcher.light else "file", path, 0))
                    wait = max(AUTO_POLL, 30 * (time.time() - started))  # cartelle enormi: guardo di rado
                else:
                    watcher = None
            except Exception as e:
                debug(f"[auto] {e!r}")
                wait = 60

    def program_loop(self):
        """Nota i programmi appena partiti: quelli firmati sono a posto, gli sconosciuti vanno controllati."""
        if os.name != "nt" or self.stop_event_watch.wait(30):
            return
        while not self.stop_event_watch.wait(PROGRAM_POLL):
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
        sig = signatures(paths)
        self.programs.verify([p for p in paths if sig.get(p)])
        for path in paths:
            if not sig.get(path):
                self.arrivals.put(("program", path, 0))

    def guard_loop(self):
        """Ogni minuto guarda le nuove estensioni e cosa si e' aggiunto all'avvio di Windows."""
        if self.stop_event_watch.wait(45):
            return
        tasks_due = 0.0
        while True:
            try:
                if self.cfg.get("auto_ext", True):
                    for found in self.extensions.news():
                        self.q.put(("extension", found))
                if self.cfg.get("auto_startup", True):
                    items = registry_autostart() + folder_autostart() if os.name == "nt" else []
                    news = self.guard.news("sistema", items) if os.name == "nt" else []
                    if os.name == "nt" and time.time() >= tasks_due and not fullscreen_busy():  # non durante un gioco
                        tasks_due = time.time() + 900
                        tasks = task_autostart()
                        if tasks is not None:  # un elenco non riuscito non deve cancellare quello noto
                            news += self.guard.news("attivita", tasks)
                    for item in news:
                        self.check_startup(item)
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
        sig = signatures(files)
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
                if ((index is not None or self.auto_engine.proc or (self.second.procs and not busy))
                        and time.time() - last > AUTO_IDLE_STOP):
                    index = None  # libera la memoria
                    self.auto_engine.stop()
                    if not busy:
                        self.second.stop()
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
        if not detail and known:
            source, detail = "Elenco minacce", f"Impronta nota: {known[:16]}..."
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
            self.notify(f"{name} si è aggiunto ai programmi che partono con Windows. Se non lo volevi: "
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
        admin = "" if item["where"] == "Utente" else " (Windows può chiedere il permesso di amministratore)"
        self.popup(f"Si è aggiunto ai programmi che partono con Windows:\n\n{name}\n{command}\n\n"
                   f"Non lo riconosco come programma firmato. Se non sai che cos'è, disattivalo{admin}.",
                   [("Disattivalo", off), ("Lascialo", None)])

    def extension_alert(self, browser, name, risk, detail):
        text = (f"Nuova estensione in {browser}: {name}\nRischio {risk.lower()}: {detail}.\n\nSe non l'hai "
                f"aggiunta tu, rimuovila da {browser}: Menu, Estensioni, Gestisci estensioni.")
        debug(f"[estensioni] {browser}: {name} (rischio {risk}: {detail})")
        if risk == "Alto" and not fullscreen_busy():
            self.popup(text, [("Ho capito", None)])
        else:
            self.notify(text.replace("\n\n", " ").replace("\n", " "))

    def popup(self, text, buttons):
        """Riquadro in basso a destra, sopra le altre finestre ma senza bloccare niente."""
        win = tk.Toplevel(self)
        win.title("Mio Antivirus")
        win.configure(bg=ttk.Style(self).lookup(".", "background"))
        win.resizable(False, False)
        win.attributes("-topmost", True)
        ttk.Label(win, text=text, justify="center", wraplength=420, padding=(30, 18)).pack()
        row = ttk.Frame(win)
        row.pack(padx=16, pady=(0, 16))

        def press(action):
            win.destroy()
            if action:
                action()
        for label, action in buttons:
            ttk.Button(row, text=label, command=lambda a=action: press(a)).pack(side="left", padx=6)
        win.update_idletasks()
        self.popups = [w for w in self.popups if w.winfo_exists()]
        above = sum(w.winfo_reqheight() + 40 for w in self.popups)  # non uno sopra l'altro
        self.popups.append(win)
        top = max(10, win.winfo_screenheight() - win.winfo_reqheight() - 90 - above)
        win.geometry(f"+{win.winfo_screenwidth() - win.winfo_reqwidth() - 24}+{top}")
        return win

    def notify(self, text):
        debug(f"[avviso] {text}")
        if self.tray:
            try:
                self.tray.notify(text[:250], "Mio Antivirus")
                return
            except Exception as e:
                debug(f"avviso: {e!r}")
        messagebox.showinfo("Mio Antivirus", text)

    def usb_prompt(self, root):
        if not self.cfg.get("auto_usb", True):
            return
        debug(f"[auto] collegata un'unita': {root}")
        drive = root[:2]
        if fullscreen_busy():  # non interrompo giochi e video
            self.notify(f"Hai collegato l'unità {drive}. Per controllarla: tasto destro sull'unità, "
                        "Scansiona con Mio Antivirus.")
            return
        self.popup(f"Hai collegato un'unità ({drive}).\nVuoi controllarla?",
                   [("Scansiona", lambda: self.usb_scan(root)), ("No, grazie", None)])

    def usb_scan(self, root, waiting=False):
        if not os.path.isdir(root) or (waiting and root not in self.usb_waiting):
            self.usb_waiting.discard(root)  # tolta, oppure hai premuto Ferma
            return
        if self.worker and self.worker.is_alive():
            if not waiting:
                self.notify(f"C'è già un'operazione in corso: controllo {root[:2]} appena finisce.")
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
            self.notify("Scansione rapida settimanale avviata. Per fermarla: tasto destro sull'icona, "
                        "Ferma scansione.")
            self.start_scan(True, kind="Settimanale")

    def toggle_auto(self, key):
        self.cfg[key] = not self.cfg.get(key, True)
        save_config(self.cfg)
        debug(f"[auto] {key}: {self.cfg[key]}")
        self.show_auto_state()

    def show_auto_state(self):
        for key, label, on, off in AUTO_CHECKS:
            self.auto_buttons[key].config(text=f"{label}: {on if self.cfg.get(key, True) else off}")
        self.report_toggle.config(
            text=f"Segnalazioni automatiche: {'accese' if self.cfg.get('auto_report', True) else 'spente'}")

    def quarantine(self):
        """Sposta in quarantena le righe selezionate nella tabella dei risultati."""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Quarantena", "Seleziona prima uno o piu' risultati.")
            return
        if not messagebox.askyesno("Quarantena", f"Spostare {len(sel)} file in quarantena?"):
            return
        for item in sel:
            source, path, detail, status = self.tree.item(item, "values")
            if status == "IN QUARANTENA":
                continue
            if is_protected(path):
                self.log(f"Non spostato (file di Windows): {path}")
                continue
            status = self.try_quarantine(path, source, detail, count=False)
            self.tree.set(item, "stato", status)
            self.log(f"In quarantena: {path}" if status == "IN QUARANTENA" else f"{path}: {status}")
            if status == "IN QUARANTENA":
                suspects_remove(path)
        self.refresh_quar_count()

    def mark_safe(self):
        """I file selezionati non verranno piu' segnalati (si ricorda la loro impronta)."""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Segna come sicuro", "Seleziona prima uno o piu' risultati.")
            return
        if not messagebox.askyesno("Segna come sicuro", f"Segnare {len(sel)} file come sicuri?\n"
                                   "Non verranno piu' segnalati finche' restano identici."):
            return
        for item in sel:
            source, path, detail, status = self.tree.item(item, "values")
            try:
                allow_add(hash_sha256(path))
                suspects_remove(path)
                detection_add(path, source, detail, "segnato come sicuro da chi usa il computer", kind="utente")
                self.tree.set(item, "stato", "Approvato da te")
                self.log(f"Segnato come sicuro: {path}")
                self.refresh_suspects()
            except OSError as e:
                self.log(f"Impossibile leggere {path}: {e}")

    def refresh_quar_count(self):
        self.refresh_suspects()
        self.btn_quar.config(text=f"Quarantena ({len(quar_load())})")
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
        win.title("Quarantena")
        win.geometry("980x440")
        self.quar_win = win
        ttk.Label(win, text="File messi in quarantena: sono isolati e rinominati, quindi non possono "
                            "essere eseguiti.").pack(anchor="w", padx=8, pady=8)
        cols = ("data", "file", "fonte", "dettaglio", "dimensione")
        tv = ttk.Treeview(win, columns=cols, show="headings", selectmode="extended")
        for c, w in zip(cols, (120, 380, 130, 230, 80)):
            tv.heading(c, text=c.capitalize())
            tv.column(c, width=w, anchor="w")
        tv.pack(fill="both", expand=True, padx=8)
        self.quar_tree = tv
        row = ttk.Frame(win)
        row.pack(fill="x", padx=8, pady=8)
        ttk.Button(row, text="Ripristina selezionati", command=self.quar_restore_selected).pack(side="left")
        ttk.Button(row, text="Elimina definitivamente", command=self.quar_delete_selected).pack(side="left", padx=8)
        ttk.Button(row, text="Chiudi", command=win.destroy).pack(side="right")
        self.refresh_quar_window()

    def refresh_quar_window(self):
        tv = self.quar_tree
        for i in tv.get_children():
            tv.delete(i)
        safe = verified_safe()
        for it in reversed(quar_load()):
            mark = "FALSO ALLARME \u00b7 " if safe and quar_sha(it) in safe else ""
            tv.insert("", "end", iid=it["id"], values=(it["date"], it["original"], it["source"],
                                                        mark + it["detail"], fmt_size(it.get("size", 0))))

    def quar_restore_selected(self):
        sel = self.quar_tree.selection()
        if not sel:
            messagebox.showinfo("Quarantena", "Seleziona prima uno o piu' file.", parent=self.quar_win)
            return
        if not messagebox.askyesno("Ripristina", f"Ripristinare {len(sel)} file nella posizione originale?\n"
                                   "Potrebbero essere pericolosi.", parent=self.quar_win):
            return
        errors = []
        for qid in sel:
            try:
                quar_restore(qid)
            except Exception as e:
                errors.append(str(e))
        self.refresh_quar_count()
        if errors:
            messagebox.showwarning("Ripristina", "\n".join(errors), parent=self.quar_win)

    def quar_delete_selected(self):
        sel = self.quar_tree.selection()
        if not sel:
            messagebox.showinfo("Quarantena", "Seleziona prima uno o piu' file.", parent=self.quar_win)
            return
        if not messagebox.askyesno("Elimina", f"Eliminare definitivamente {len(sel)} file?\n"
                                   "L'operazione non si puo' annullare.", parent=self.quar_win):
            return
        for qid in sel:
            try:
                quar_delete(qid)
            except Exception as e:
                messagebox.showwarning("Elimina", str(e), parent=self.quar_win)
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


HELPER_JOBS = {"--prova-firme": prova_firme, "--motore2": motore2, "--compila-regole": compila_regole}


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
        app = App(server, start_hidden="--tray" in args, scan_target=target)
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
