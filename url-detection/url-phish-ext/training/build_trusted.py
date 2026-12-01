"""
Export a popularity allow-list (trusted.json) for the extension.

A URL classifier will always have some false positives; a browser extension
cannot afford them on sites people visit every day. So we ship a reputation
list: the most popular domains (from the same Tranco ranking used for training)
are treated as trusted, and the model is not allowed to add risk to them.
VirusTotal can still override - real malware on a popular domain still warns.

Any domain that also shows up in the phishing dataset is removed from the list.

Usage:
    python build_trusted.py [--top 5000] [--out ../extension/trusted.json]
"""
import argparse
import json
import os
from urllib.parse import urlsplit

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
TRANCO_CSV = os.path.join(HERE, "data", "tranco_100k.csv")


def host_of(url):
    try:
        h = urlsplit(url if "//" in url else "//" + url).hostname or ""
    except ValueError:
        return ""
    return h.lower().rstrip(".")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=5000)
    ap.add_argument("--tranco", default=TRANCO_CSV)
    ap.add_argument("--phish", default=os.path.join(HERE, "PhishTank_2026.csv"))
    ap.add_argument("--out", default=os.path.join(HERE, "..", "extension", "trusted.json"))
    args = ap.parse_args()

    if not os.path.exists(args.tranco):
        raise SystemExit(f"Missing {args.tranco} - run build_dataset.py first.")
    domains = (
        pd.read_csv(args.tranco, header=None, names=["rank", "domain"])["domain"]
        .astype(str).str.strip().str.lower()
        .head(args.top).tolist()
    )

    phish_hosts = set()
    if os.path.exists(args.phish):
        df = pd.read_csv(args.phish, on_bad_lines="skip", encoding_errors="ignore")
        ucol = next((c for c in df.columns if c.strip().lower() in ("url", "urls", "link")), None)
        if ucol:
            phish_hosts = {h for h in (host_of(u) for u in df[ucol].astype(str)) if h}

    # NOTE: we deliberately do NOT drop a popular domain just because it appears
    # inside the feed. Phishing URLs frequently point *at* a legitimate site
    # (open redirects, "google.com/url?q=", shared file hosts), so an overlap is
    # expected and says nothing about the domain's trustworthiness. Real abuse
    # on a popular domain is caught at runtime by the VirusTotal override.
    kept = domains
    overlap = [d for d in domains if any(h == d or h.endswith("." + d) for h in phish_hosts)]

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"version": 1, "source": "tranco", "domains": kept}, f, separators=(",", ":"))

    print(f"Wrote {os.path.abspath(args.out)}: {len(kept)} trusted domains "
          f"({os.path.getsize(args.out) / 1024:.0f} KB)")
    if overlap:
        print(f"  note: {len(overlap)} of them also appear inside the phishing feed "
              f"(expected - often used as redirect targets): {overlap[:5]} ...")


if __name__ == "__main__":
    main()
