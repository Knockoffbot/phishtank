"""
Pull a few held-out phishing samples from Nazario_5.csv so you can paste real
subject/body text into a test email, instead of hand-writing phishing content.

Usage:
    python sample_for_testing.py phishing-mail-data/Nazario_5.csv

Prints N random rows (default 5) with subject + body, skipping ones with no body.
"""
import sys, pandas as pd, random

path = sys.argv[1] if len(sys.argv) > 1 else "phishing-mail-data/Nazario_5.csv"
n = int(sys.argv[2]) if len(sys.argv) > 2 else 5

df = pd.read_csv(path, on_bad_lines="skip", encoding_errors="ignore")
col = {c.lower(): c for c in df.columns}
subj_col, body_col = col.get("subject"), col.get("body")
if body_col is None:
    sys.exit(f"No 'body' column found. Columns: {list(df.columns)}")

df = df.dropna(subset=[body_col])
df = df[df[body_col].astype(str).str.len() > 40]
rows = df.sample(n=min(n, len(df)), random_state=random.randint(0, 10000))

for i, (_, r) in enumerate(rows.iterrows(), 1):
    subj = str(r[subj_col]) if subj_col and pd.notna(r[subj_col]) else "(no subject)"
    body = str(r[body_col])[:1500]
    print(f"\n{'='*70}\nSAMPLE {i}\n{'='*70}")
    print(f"Subject: {subj}\n")
    print(body)

print(f"\n{'='*70}")
print("These are real phishing emails from the Nazario corpus (research dataset).")
print("Paste one's subject/body into your test send from the temp mail account.")
print()
print("To also test the VirusTotal path: in the body text, replace an existing")
print("link's href with your own test URL (e.g. your domain of interest), making")
print("sure the anchor/display text still looks like a normal link. Do this")
print("manually in your mail client's HTML/link editor, not by hardcoding it here.")
