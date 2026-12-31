#!/usr/bin/env python3
"""Pubblica una nuova versione di Mio Antivirus (lo usa SOLO chi sviluppa il programma).

Uso:  python pubblica.py https://raw.githubusercontent.com/UTENTE/ARCHIVIO/main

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


def main():
    if len(sys.argv) != 2 or not sys.argv[1].startswith("https://"):
        sys.exit(__doc__)
    base = sys.argv[1].rstrip("/")
    code = Path("mio_antivirus.py").read_bytes()
    version = re.search(rb'APP_VERSION = "([\d.]+)"', code).group(1).decode()
    key = load_key(Path("chiave_privata.json"))
    sha = hashlib.sha256(code).hexdigest()
    digest = bytes.fromhex("3031300d060960864801650304020105000420") + \
        hashlib.sha256(f"{version}\n{sha}".encode()).digest()
    size = (key["n"].bit_length() + 7) // 8
    block = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    sig = pow(int.from_bytes(block, "big"), key["d"], key["n"])
    Path("versione.json").write_text(json.dumps(
        {"version": version, "url": base + "/mio_antivirus.py", "sha256": sha, "sig": hex(sig)}))
    Path("aggiornamenti.json").write_text(json.dumps({"url": base + "/versione.json", "n": hex(key["n"])}))
    print(f"Pronto: versione {version}. Carica online mio_antivirus.py (identico) e versione.json.")


if __name__ == "__main__":
    main()
