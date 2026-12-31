#!/usr/bin/env python3
"""Pubblica una nuova versione di Mio Antivirus (lo usa SOLO chi sviluppa il programma).

Uso:  python pubblica.py https://raw.githubusercontent.com/UTENTE/ARCHIVIO/main
      python pubblica.py --falsi-allarmi IMPRONTA [IMPRONTA ...] [-IMPRONTA_DA_TOGLIERE ...]

Il secondo comando aggiunge (o toglie) impronte SHA-256 in falsi_allarmi.json: i file che hai controllato e
sono puliti. Va caricato online accanto a versione.json: gli antivirus installati lo scaricano da soli.
Le segnalazioni le puo' mandare chiunque: metti qui un file solo dopo averlo verificato.

La prima volta crea la chiave privata (chiave_privata.json): tienila segreta, non caricarla online.
Crea: aggiornamenti.json (va messo accanto al programma installato) e versione.json
(va caricato online insieme a mio_antivirus.py)."""
import hashlib
import json
import re
import secrets
import sys
from pathlib import Path


def is_prime(n):
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if any(n % p == 0 for p in small):
        return n in small
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(40):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits):
    while True:
        p = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if p % 65537 != 1 and is_prime(p):
            return p


def load_key(path):
    if path.exists():
        return {k: int(v, 16) for k, v in json.loads(path.read_text()).items()}
    print("Creo la chiave privata (qualche secondo)...")
    p, q = prime(1536), prime(1536)
    key = {"n": p * q, "d": pow(65537, -1, (p - 1) * (q - 1))}
    path.write_text(json.dumps({k: hex(v) for k, v in key.items()}))
    return key


def sign(message, key):
    digest = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    size = (key["n"].bit_length() + 7) // 8
    block = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    return hex(pow(int.from_bytes(block, "big"), key["d"], key["n"]))


def false_alarms(changes):
    if not Path("chiave_privata.json").exists():
        sys.exit("Manca chiave_privata.json: serve la stessa usata per le versioni.")
    if not all(re.fullmatch("-?[0-9a-fA-F]{64}", c) for c in changes):
        sys.exit("Servono impronte SHA-256 (64 caratteri), con un - davanti per toglierle.")
    path = Path("falsi_allarmi.json")
    old = json.loads(path.read_text()) if path.exists() else {"numero": 0, "sha256": []}
    hashes = set(old["sha256"])
    for change in changes:
        if change.startswith("-"):
            hashes.discard(change[1:].lower())
        else:
            hashes.add(change.lower())
    number, hashes = old["numero"] + 1, sorted(hashes)  # il numero cresce sempre: l'ultimo elenco vince
    message = ("falsi-allarmi\n%d\n" % number + "\n".join(hashes)).encode()
    signature = sign(message, load_key(Path("chiave_privata.json")))
    path.write_text(json.dumps({"numero": number, "sha256": hashes, "firma": signature}, indent=1))
    print(f"Pronto: elenco numero {number}, {len(hashes)} file verificati. Carica online falsi_allarmi.json.")


def main():
    if sys.argv[1:2] == ["--falsi-allarmi"]:
        return false_alarms(sys.argv[2:])
    if len(sys.argv) != 2 or not sys.argv[1].startswith("https://"):
        sys.exit(__doc__)
    base = sys.argv[1].rstrip("/")
    code = Path("mio_antivirus.py").read_bytes()
    version = re.search(rb'APP_VERSION = "([\d.]+)"', code).group(1).decode()
    key = load_key(Path("chiave_privata.json"))
    sha = hashlib.sha256(code).hexdigest()
    Path("versione.json").write_text(json.dumps(
        {"version": version, "url": base + "/mio_antivirus.py", "sha256": sha,
         "sig": sign(f"{version}\n{sha}".encode(), key)}))
    Path("aggiornamenti.json").write_text(json.dumps({"url": base + "/versione.json", "n": hex(key["n"])}))
    print(f"Pronto: versione {version}. Carica online mio_antivirus.py (identico) e versione.json.")


if __name__ == "__main__":
    main()
