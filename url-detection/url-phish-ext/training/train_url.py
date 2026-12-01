"""
Train a phishing-URL classifier on the URL string alone (no page content
needed) and export it as model.json for the extension.

Usage:
    pip install scikit-learn pandas
    python build_dataset.py            # builds urls.csv (balanced, both classes)
    python train_url.py urls.csv [out_model_path]

urls.csv needs:
    url    - the full URL (e.g. http://paypa1-secure.com/login)
    label  - 1 = phishing/malicious, 0 = legitimate

WHY THIS REPLACED THE OLD SCRIPT
--------------------------------
The first version happily trained on a PhishTank export where *every* row was
label=1. A single-class dataset has no decision boundary: logistic regression
just pushes every input towards "phishing", the exported intercept ends up
positive, and the extension then calls google.com 98% malicious. This version
refuses to train on one-class data and reports the metric that actually
matters for a browser extension: the false-positive rate on legitimate URLs.

Why char n-grams instead of word n-grams (unlike the email model):
URLs don't really have "words" — the signal is in character patterns: lots of
hyphens, digit/letter substitutions (paypa1), long subdomain chains, suspicious
TLDs, etc. Char n-grams (3-5 chars) capture that; word n-grams mostly wouldn't.
"""
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

# IMPORTANT: must match charWbNgrams()/mlScore() in analyzer.js
VEC = dict(
    analyzer="char_wb",
    ngram_range=(3, 5),
    max_features=15000,
    min_df=3,
    sublinear_tf=True,
    norm="l2",
    lowercase=True,
)

path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "urls.csv")
out_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "extension", "model.json")

df = pd.read_csv(path, on_bad_lines="skip", encoding_errors="ignore")
cols = {c.lower(): c for c in df.columns}
url_col = cols.get("url") or cols.get("urls") or cols.get("link")
lab_col = cols.get("label") or cols.get("type") or cols.get("status") or cols.get("result")
if url_col is None or lab_col is None:
    sys.exit(f"Need url+label columns. Found: {list(df.columns)}. Rename them and rerun.")

df = df.rename(columns={url_col: "url", lab_col: "label"}).dropna(subset=["url", "label"])
df["url"] = df["url"].astype(str).str.strip().str.slice(0, 500)

# normalize common label spellings (phishing/bad/1 -> 1, legitimate/good/0 -> 0)
if df["label"].dtype == object:
    df["label"] = df["label"].astype(str).str.lower().map(
        lambda v: 1 if v in ("1", "1.0", "phishing", "bad", "malicious", "phish", "yes") else
                  0 if v in ("0", "0.0", "legitimate", "good", "benign", "safe", "no") else None
    )
df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)
df = df.drop_duplicates(subset=["url"])

n = len(df)
n_pos = int((df["label"] == 1).sum())
n_neg = n - n_pos
print(f"Loaded {n} URLs | phishing={n_pos} legit={n_neg}")

# ---- the guard that was missing the first time -----------------------------
if n_pos == 0 or n_neg == 0:
    sys.exit(
        "\n*** REFUSING TO TRAIN: dataset has only one class ***\n"
        f"    phishing={n_pos}  legitimate={n_neg}\n"
        "    A model trained on phishing only learns 'everything is phishing',\n"
        "    which is exactly what makes real sites like google.com get flagged.\n"
        "    Run build_dataset.py first, or add rows with label=0.\n")
minority = min(n_pos, n_neg) / n
if minority < 0.05:
    sys.exit(
        f"\n*** REFUSING TO TRAIN: classes are {n_pos}:{n_neg} ({minority:.1%} minority) ***\n"
        "    Add more of the minority class (build_dataset.py --legit N).\n")

X_tr, X_te, y_tr, y_te = train_test_split(
    df["url"], df["label"], test_size=0.2, stratify=df["label"], random_state=42
)

vec = TfidfVectorizer(**VEC)
Xtr = vec.fit_transform(X_tr)
clf = LogisticRegression(max_iter=2000, C=1.0, class_weight="balanced")
clf.fit(Xtr, y_tr)

p_te = clf.predict_proba(vec.transform(X_te))[:, 1]
y = y_te.to_numpy()

print("\n--- evaluation on the 20% hold-out split ---")
print(f"{'thresh':>7} {'TPR (phish caught)':>20} {'FPR (legit flagged)':>21} {'precision':>10}")
for t in (0.50, 0.80, 0.90, 0.95, 0.98):
    pred = p_te >= t
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    tpr = tp / max(1, int((y == 1).sum()))
    fpr = fp / max(1, int((y == 0).sum()))
    prec = tp / max(1, tp + fp)
    print(f"{t:>7.2f} {tpr:>19.1%} {fpr:>20.2%} {prec:>9.1%}")

print(f"\nmedian p  legit={np.median(p_te[y == 0]):.4f}  phishing={np.median(p_te[y == 1]):.4f}")

# FPR at the threshold the extension actually uses for "the model is talking"
fpr_at_09 = float(((p_te >= 0.90) & (y == 0)).sum() / max(1, int((y == 0).sum())))
if fpr_at_09 > 0.02:
    print(f"WARNING: {fpr_at_09:.1%} of legitimate URLs score >= 0.90 - model will cause false alarms.")

coef = clf.coef_[0]
model = {
    "version": 2,
    "intercept": float(clf.intercept_[0]),
    "terms": {t: [round(float(vec.idf_[i]), 5), round(float(coef[i]), 5)]
              for t, i in vec.vocabulary_.items()},
}
os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(model, f, separators=(",", ":"))
print(f"Wrote {os.path.abspath(out_path)} with {len(model['terms'])} terms "
      f"({os.path.getsize(out_path) / 1024:.0f} KB)")
