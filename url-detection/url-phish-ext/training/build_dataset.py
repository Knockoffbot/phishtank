"""
Build a BALANCED url/label dataset for train_url.py.

The original project trained on a PhishTank export where every row was
label=1 (phishing). A classifier that has never seen a legitimate URL can
only learn "everything is phishing", which is why google.com / youtube.com
scored ~99% malicious. This script adds a real negative class.

Usage:
    python build_dataset.py [--legit N] [--out urls.csv]

Sources:
  * phishing : training/PhishTank_2026.csv          (label 1)
  * legitimate: Tranco top-100k domains             (label 0)
                https://tranco-list.eu  (research-grade ranking of
                popular domains: Cisco Umbrella + Majestic + Chrome UX +
                Farsight + Cloudflare Radar)

For every popular domain we synthesise a handful of realistic URLs
(home page, deep paths, query strings, common subdomains) so the model
learns that "long URL" or "has a query string" is NOT phishing by itself.
"""
import argparse
import os
import random
import urllib.request

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
TRANCO_CSV = os.path.join(DATA, "tranco_100k.csv")
TRANCO_API = "https://tranco-list.eu/api/lists/date/latest"

random.seed(1234)

PATHS = [
    "/", "/about", "/contact", "/login", "/signin", "/signup", "/help",
    "/support", "/products", "/pricing", "/blog", "/news", "/careers",
    "/terms", "/privacy", "/faq", "/download", "/docs/", "/user/profile",
    "/en/", "/index.php", "/index.html", "/category/news", "/p/1234",
    "/search", "/search?q=weather", "/search?q=laptop+under+50000",
    "/article/how-to-reset-your-password", "/watch", "/sitemap.xml",
]
QUERIES = [
    "", "", "", "?utm_source=newsletter&utm_medium=email",
    "?id=12345", "?page=2", "?ref=homepage", "?lang=en", "?v=2.1.3",
]
SUBDOMAINS = ["www", "m", "app", "api", "support", "help", "blog", "shop", "news", "mail"]
SCHEMES = ["https://"] * 12 + ["http://"]  # a few plain-http sites still exist


def download_tranco(n_domains: int, dest: str = None) -> None:
    dest = dest or TRANCO_CSV
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.exists(dest):
        return
    meta = __import__("json").load(urllib.request.urlopen(TRANCO_API, timeout=60))
    url = meta["download"].replace("/1000000", f"/{n_domains}")
    print(f"Downloading Tranco list {meta['list_id']} -> {dest}")
    urllib.request.urlretrieve(url, dest)


def load_legit_domains() -> list:
    df = pd.read_csv(TRANCO_CSV, header=None, names=["rank", "domain"])
    df = df[df["domain"].astype(str).str.contains(r"\.", regex=True)]
    return df["domain"].astype(str).str.strip().str.lower().tolist()


def load_tail_domains(n: int, min_rank: int = 100_000) -> list:
    """Random sample of lower-ranked (but still real) domains.

    Without these the model only ever sees short, clean, popular hosts as
    "legitimate", so an ordinary long-tail domain like
    "my-random-shop-name.example" looks just like a phishing string and gets a
    high score. Mixing the tail in teaches it that long/odd hosts are normal.
    """
    path = os.path.join(DATA, "tranco_1m.csv")
    if not os.path.exists(path):
        download_tranco(1_000_000, path)
    df = pd.read_csv(path, header=None, names=["rank", "domain"])
    tail = df[df["rank"] > min_rank]["domain"].astype(str).str.lower().str.strip().tolist()
    tail = [d for d in tail if "." in d]
    random.shuffle(tail)
    return tail[:n]


def synth_urls(domains: list, n: int) -> list:
    """Turn popular domains into realistic benign URLs."""
    out = []
    seen = set()
    i = 0
    while len(out) < n and i < len(domains):
        d = domains[i]
        i += 1
        host_variants = [d]
        if random.random() < 0.65:
            host_variants.append(random.choice(SUBDOMAINS) + "." + d)
        if random.random() < 0.15:
            host_variants.append(random.choice(SUBDOMAINS) + "." + random.choice(SUBDOMAINS) + "." + d)
        for host in host_variants:
            url = random.choice(SCHEMES) + host + random.choice(PATHS) + random.choice(QUERIES)
            if url in seen:
                continue
            seen.add(url)
            out.append(url)
            if len(out) >= n:
                break
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--legit", type=int, default=0,
                    help="number of legitimate URLs (0 = match the phishing count)")
    ap.add_argument("--tranco", type=int, default=100_000, help="Tranco list size to fetch")
    ap.add_argument("--tail-frac", type=float, default=0.5,
                    help="share of legitimate URLs built from lower-ranked domains")
    ap.add_argument("--phish", default=os.path.join(HERE, "PhishTank_2026.csv"))
    ap.add_argument("--out", default=os.path.join(HERE, "urls.csv"))
    args = ap.parse_args()

    phish = pd.read_csv(args.phish, on_bad_lines="skip", encoding_errors="ignore")
    phish.columns = [c.strip().lower() for c in phish.columns]
    ucol = next((c for c in ("url", "urls", "link") if c in phish.columns), None)
    lcol = next((c for c in ("label", "type", "status", "result") if c in phish.columns), None)
    if ucol is None or lcol is None:
        raise SystemExit(f"PhishTank file needs url+label columns, found {list(phish.columns)}")
    phish = phish.rename(columns={ucol: "url", lcol: "label"})
    phish["label"] = 1

    download_tranco(args.tranco)
    n_legit = args.legit or len(phish)
    n_tail = int(n_legit * args.tail_frac)
    head_domains = load_legit_domains()[:50_000]

    legit_urls = synth_urls(head_domains, n_legit - n_tail)
    if n_tail:
        try:
            tail = load_tail_domains(n_tail)
            legit_urls += synth_urls(tail, n_tail)
            print(f"mixed in {len(set(u.split('/')[2] for u in legit_urls[-n_tail:]))} lower-ranked domains")
        except Exception as e:
            print(f"could not load tail domains ({e}); using head domains only")
            legit_urls = synth_urls(head_domains, n_legit)

    legit = pd.DataFrame({"url": legit_urls, "label": 0})
    out = pd.concat([phish[["url", "label"]], legit], ignore_index=True)
    out["url"] = out["url"].astype(str).str.strip().str.slice(0, 500)
    out = out[out["url"].str.len() > 8]
    out = out.drop_duplicates(subset=["url"]).sample(frac=1, random_state=42)

    out.to_csv(args.out, index=False)
    print(f"Wrote {args.out}")
    print(f"  rows={len(out)}  phishing={int(out['label'].sum())}  legit={int((out['label'] == 0).sum())}")
    if out["label"].nunique() < 2:
        raise SystemExit("Dataset still has only one class - refusing to continue.")


if __name__ == "__main__":
    main()
