"""Cria manual_sources_<ID>.csv a partir das páginas de resultados guardadas no Tor Browser.

Uso: python csv_fontes.py A3 PASTA
PASTA contém ahmia*.html, tor66*.html, deep*.html e escolhidos.txt (um URL por linha).
"""
import csv
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup

ENGINES = {"ahmia": "Ahmia", "tor66": "Tor66", "deep": "The Deep Searches"}
OWN = ("juhanurmihxlp77", "tor66sewebgixw", "searchgf7gdtauh")
ONION = re.compile(r"(?=(https?://[a-z2-7.]*[a-z2-7]{56}\.onion[^\s\"'<>]*))", re.I)  # sobrepostos: um URL dentro de outro
MAX = 20  # resultados por página, como no protocolo


def key(url):
    p = urlsplit(url.strip())
    return f"{p.netloc.lower()}{p.path.rstrip('/')}?{p.query}"


def target(link):
    """Endereço .onion final de uma ligação (o Ahmia embrulha-o num redirect), ou None."""
    urls = [u for u in ONION.findall(unquote(link)) if not any(o in urlsplit(u).netloc.lower() for o in OWN)]
    return urls[-1] if urls else None


def results(html):
    found = {}
    for a in BeautifulSoup(html, "html.parser").find_all("a", href=True):
        url, title = target(a["href"]), " ".join(a.get_text(" ").split())
        if not url:
            continue
        old = found.get(key(url))
        # o mesmo resultado pode ter duas ligações: fica o texto que não é um endereço
        if old is None or (".onion" in old[1] or not old[1]) and title and ".onion" not in title:
            found[key(url)] = (old[0] if old else url, title or (old[1] if old else ""))
    return list(found.items())[:MAX]


def main(sid, folder):
    folder = Path(folder)
    rows = {}
    for prefix, engine in ENGINES.items():
        pages = sorted(p for p in folder.glob("*.htm*") if p.name.lower().startswith(prefix))
        n = 0
        for page in pages:
            for k, (url, title) in results(page.read_text(encoding="utf-8", errors="replace")):
                n += 1
                rows.setdefault(k, [url, title, engine, 0])
        print(f"{engine}: {len(pages)} página(s), {n} resultados")
    chosen = [u for u in (folder / "escolhidos.txt").read_text(encoding="utf-8").split()]
    chosen = [target(u) or u for u in chosen]
    missing = [u for u in chosen if key(u) not in rows]
    for u in chosen:
        if key(u) in rows:
            rows[key(u)][3] = 1
    out = folder / f"manual_sources_{sid}.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([["url", "title", "engine", "selected"], *rows.values()])
    print(f"Total sem repetidos: {len(rows)} | escolhidos: {sum(r[3] for r in rows.values())} de {len(chosen)}")
    print(f"Escrito: {out}")
    for u in missing:
        print("AVISO: escolhido que não está nas páginas guardadas:", u)
    return 1 if missing or not rows else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
