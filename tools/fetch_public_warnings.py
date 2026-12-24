#!/usr/bin/env python3
"""Ajoute les domaines de CERT Polska et de la FSMA (CC BY 4.0) à un fichier.

Usage : python3 tools/fetch_public_warnings.py various/domains-extra.txt
Une source en panne donne un avertissement, sans bloquer l'autre.
"""
import csv, io, re, sys, urllib.request

CERT = "https://hole.cert.pl/domains/v2/domains.txt"
FSMA = ("https://www.fsma.be/fr/warnings/de-companies-operating-unlawfully-in-belgium"
        "?title=&field_ct_website_uri=&field_ct_warning_types_target_id_1=All&page=&_format=csv")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,24}|xn--[a-z0-9-]+)$")
# Plateformes partagées : ne jamais bloquer le domaine entier.
SHARED = {"google.com", "drive.google.com", "docs.google.com", "sites.google.com", "play.google.com",
          "apps.apple.com", "facebook.com", "instagram.com", "whatsapp.com", "wa.me", "youtube.com",
          "twitter.com", "x.com", "linkedin.com", "tiktok.com", "t.me", "telegram.me", "github.com",
          "bit.ly", "fsma.be"}

def clean(value):
    v = value.strip().strip("()[]<>\"'.,;").lower()
    v = re.sub(r"^https?://", "", v)
    v = re.split(r"[/?#:]", v, maxsplit=1)[0].strip(".")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    v = v.removeprefix("www.")  # l'appli teste aussi les domaines parents
    if not DOMAIN.match(v) or v in SHARED:
        return None
    return v

def download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "HypatiaDatabases"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode("utf-8-sig", "replace")

def parse_cert(text):
    return {d for d in map(clean, text.splitlines()) if d}

def parse_fsma(text):
    first = text.split("\n", 1)[0]
    delim = ";" if first.count(";") > first.count(",") else ","
    rows = csv.reader(io.StringIO(text), delimiter=delim)
    header = [c.strip().lower() for c in next(rows, [])]
    cols = [i for i, c in enumerate(header) if re.search(r"web|url|site", c)]
    if not cols:
        raise ValueError(f"colonne des sites web introuvable : {header}")
    found = set()
    for row in rows:
        for i in cols:
            if i < len(row):
                found.update(d for d in map(clean, re.split(r"[\s,;|]+", row[i])) if d)
    return found

def main():
    csv.field_size_limit(10_000_000)
    with open(sys.argv[1], "a", encoding="ascii") as out:
        for name, url, parse, minimum in (("CERT Polska", CERT, parse_cert, 10000),
                                          ("FSMA", FSMA, parse_fsma, 100)):
            try:
                domains = parse(download(url))
                if len(domains) < minimum:
                    print(f"::warning::{name} : seulement {len(domains)} domaines (format changé ?)")
                out.write("\n" + "".join(d + "\n" for d in sorted(domains)))
                print(f"{name} : {len(domains)} domaines")
            except Exception as e:
                print(f"::warning::{name} : {e}")

if __name__ == "__main__":
    main()
