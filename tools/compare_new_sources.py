#!/usr/bin/env python3
"""Compte les domaines de CERT Polska et Meta absents de hypatia-domains-bloom.bin.

Usage (à la racine de HypatiaDatabases) :  python3 tools/compare_new_sources.py
Bibliothèque standard seulement ; git requis pour Meta. Ne modifie aucune base.
"""
import argparse, csv, ipaddress, pathlib, re, struct, subprocess, sys, tempfile, urllib.request

CERT_URL = "https://hole.cert.pl/domains/v2/domains.txt"
META_REPO = "https://github.com/meta/threat-research.git"
# Meta publie aussi des réseaux de désinformation : on ne garde que les fichiers techniques.
META_KEEP = re.compile(r"malware|malicious|spyware|surveillance|hack|mobile|phish", re.I)
# Plateformes partagées : bloquer le domaine entier casserait des services légitimes.
SHARED = {"google.com", "drive.google.com", "docs.google.com", "play.google.com", "facebook.com",
          "instagram.com", "whatsapp.com", "youtube.com", "twitter.com", "t.me", "github.com",
          "dropbox.com", "mediafire.com", "bit.ly", "github.io", "blogspot.com", "firebaseapp.com",
          "web.app", "herokuapp.com", "apple.com", "microsoft.com", "discord.com", "telegram.org"}
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,24}|xn--[a-z0-9-]+)$")
M = (1 << 64) - 1

def rotl(x, r): return ((x << r) | (x >> (64 - r))) & M

def fmix(k):
    k ^= k >> 33; k = k * 0xff51afd7ed558ccd & M
    k ^= k >> 33; k = k * 0xc4ceb9fe1a85ec53 & M
    return k ^ (k >> 33)

def murmur128(data):
    """MurmurHash3 x64 128, graine 0 (celui de Guava)."""
    c1, c2, h1, h2 = 0x87c37b91114253d5, 0x4cf5ad432745937f, 0, 0
    def mk1(k): return rotl(k * c1 & M, 31) * c2 & M
    def mk2(k): return rotl(k * c2 & M, 33) * c1 & M
    end = len(data) // 16 * 16
    for i in range(0, end, 16):
        k1, k2 = struct.unpack_from("<QQ", data, i)
        h1 = (rotl(h1 ^ mk1(k1), 27) + h2) * 5 + 0x52dce729 & M
        h2 = (rotl(h2 ^ mk2(k2), 31) + h1) * 5 + 0x38495ab5 & M
    tail = data[end:]
    h2 ^= mk2(int.from_bytes(tail[8:], "little"))
    h1 ^= mk1(int.from_bytes(tail[:8], "little"))
    h1 ^= len(data); h2 ^= len(data)
    h1 = (h1 + h2) & M; h2 = (h2 + h1) & M
    h1, h2 = fmix(h1), fmix(h2)
    h1 = (h1 + h2) & M
    return h1, (h2 + h1) & M

class Bloom:
    def __init__(self, path):
        raw = pathlib.Path(path).read_bytes()
        strategy, self.k, n = struct.unpack_from(">BBi", raw)
        if strategy != 1 or len(raw) != 6 + n * 8:
            sys.exit(f"{path} : format de filtre inattendu")
        self.words, self.bits = struct.unpack_from(f">{n}Q", raw, 6), n * 64
        if not any(self.words):
            sys.exit(f"{path} : filtre vide. Utiliser la base publiée (branche unsigned) avec --bloom.")

    def __contains__(self, s):
        combined, h2 = murmur128(s.encode("ascii", "replace"))
        for _ in range(self.k):
            i = (combined & (M >> 1)) % self.bits
            if not self.words[i >> 6] >> (i & 63) & 1:
                return False
            combined = (combined + h2) & M
        return True

def clean(value):
    """Domaine normalisé à partir d'un domaine ou d'une URL « désarmée », sinon None."""
    v = value.strip().lower().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    v = re.sub(r"^(hxxp|http)s?://", "", v)
    v = re.split(r"[/?#:]", v, maxsplit=1)[0].strip(".")
    try:
        ipaddress.ip_address(v); return None
    except ValueError:
        pass
    return v if DOMAIN.match(v) else None

def cert_polska():
    req = urllib.request.Request(CERT_URL, headers={"User-Agent": "HypatiaDatabases"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return {d for d in map(clean, r.read().decode("utf-8", "replace").splitlines()) if d}

def meta(folder):
    found, files, unread = set(), 0, 0
    for path in pathlib.Path(folder).rglob("*.csv"):
        if not META_KEEP.search(path.name):
            continue
        files += 1
        before = len(found)
        with path.open(newline="", encoding="utf-8-sig", errors="replace") as f:
            for row in csv.reader(f):
                # uniquement les lignes explicitement typées domaine ou URL
                if any(re.search(r"\b(domain|url|uri)", c.strip().lower().replace("_", " "))
                       and len(c) < 30 for c in row):
                    found.update(d for d in map(clean, row) if d)
        unread += len(found) == before
    print(f"Meta : {files} fichiers CSV retenus, {unread} sans domaine nouveau lu")
    return found

def report(name, domains, bloom, outdir):
    def covered(d):  # comme l'appli : le domaine ou un domaine parent
        p = d.split(".")
        return any(".".join(p[i:]) in bloom for i in range(len(p) - 1))
    usable = domains - SHARED
    new = sorted(d for d in usable if not covered(d))
    out = pathlib.Path(outdir) / f"nouveaux-{name}.txt"
    out.write_text("".join(d + "\n" for d in new))
    pct = 100 * len(new) / len(usable) if usable else 0
    print(f"{name} : {len(usable)} domaines, {len(new)} nouveaux ({pct:.1f} %) -> {out}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bloom", default="hypatia-domains-bloom.bin")
    ap.add_argument("--meta-dir", help="copie locale de meta/threat-research")
    ap.add_argument("--out", default=".")
    a = ap.parse_args()
    bloom = Bloom(a.bloom)
    done = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("certpl", "meta"):
            try:
                if name == "certpl":
                    domains = cert_polska()
                else:
                    folder = a.meta_dir
                    if not folder:
                        subprocess.run(["git", "clone", "-q", "--depth", "1", META_REPO, tmp], check=True)
                        folder = tmp
                    domains = meta(folder)
                if not domains:
                    print(f"::warning::{name} : aucun domaine lu (format changé ?)")
                    continue
                report(name, domains, bloom, a.out)
                done += 1
            except Exception as e:
                print(f"::warning::{name} : {e}")
    if done < 2:
        sys.exit("Comparaison incomplète : voir les avertissements ci-dessus.")

if __name__ == "__main__":
    main()
