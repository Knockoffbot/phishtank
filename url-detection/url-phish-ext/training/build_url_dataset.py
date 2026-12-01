"""
Merge a PhishTank-style phishing CSV with a Tranco-style legitimate domain list
into one urls.csv (columns: url, label) for train_url.py.

Usage:
    python build_url_dataset.py

Edit SOURCES below if your filenames differ.
"""
import csv, random, sys
import pandas as pd

PHISH_CSV = "PhishTank_2026.csv"
TRANCO_CSV = "tranco_647LX.csv"
OUT = "urls.csv"
MAX_PER_CLASS = 30000   # cap so one class doesn't swamp the other
SEED = 42

random.seed(SEED)

# ---------- phishing side ----------
pdf = pd.read_csv(PHISH_CSV, on_bad_lines="skip", encoding_errors="ignore")
cols = {c.lower(): c for c in pdf.columns}
url_col = cols.get("url") or cols.get("phish_detail_url") or cols.get("link")
if url_col is None:
    sys.exit(f"Can't find a URL column in {PHISH_CSV}. Columns: {list(pdf.columns)}")
phish_urls = pdf[url_col].dropna().astype(str).str.strip()
phish_urls = phish_urls[phish_urls.str.startswith(("http://", "https://"))].drop_duplicates()
phish_urls = phish_urls.sample(n=min(MAX_PER_CLASS, len(phish_urls)), random_state=SEED)
print(f"Phishing: {len(phish_urls)} URLs from {PHISH_CSV}")

# ---------- legitimate side ----------
# Tranco files are usually "rank,domain" with NO header row.
tdf = pd.read_csv(TRANCO_CSV, header=None, names=["rank", "domain"], on_bad_lines="skip")
domains = tdf["domain"].dropna().astype(str).str.strip().drop_duplicates()
domains = domains.sample(n=min(MAX_PER_CLASS, len(domains)), random_state=SEED)
legit_urls = "https://" + domains + "/"
print(f"Legitimate: {len(legit_urls)} URLs built from {TRANCO_CSV}")

# ---------- merge + write ----------
rows = [(u, 1) for u in phish_urls] + [(u, 0) for u in legit_urls]
random.shuffle(rows)
with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["url", "label"])
    w.writerows(rows)

print(f"\nWrote {OUT}: {len(rows)} URLs "
      f"({len(phish_urls)} phishing, {len(legit_urls)} legitimate)")
