"""
Dependency-free trainer (numpy only) that produces the SAME model.json as
train_url.py. Useful when scikit-learn is not installable (no wheel for your
Python version, no compiler, offline, etc.).

    python build_dataset.py
    python train_numpy.py urls.csv [out_model_path]

Both scripts implement the same contract, which is what analyzer.js mirrors:
    TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5), min_df=3,
                    max_features=15000, sublinear_tf=True, norm="l2",
                    lowercase=True)  +  LogisticRegression(class_weight="balanced")
    model.json = {"intercept": float, "terms": {"<ngram>": [idf, coef], ...}}
"""
import json
import math
import os
import sys
from collections import Counter

import numpy as np
import pandas as pd

NGRAM_MIN, NGRAM_MAX = 3, 5
MAX_FEATURES, MIN_DF = 15000, 3
LAM = 5e-6          # L2 strength (sklearn's C=1 equivalent for this sample size)
EPOCHS, BATCH, LR = 25, 256, 0.05


def char_wb_ngrams(text):
    out = []
    for w in text.lower().split():
        padded = " " + w + " "
        L = len(padded)
        for n in range(NGRAM_MIN, NGRAM_MAX + 1):
            for i in range(L - n + 1):
                out.append(padded[i:i + n])
    return out


def load(path):
    df = pd.read_csv(path, on_bad_lines="skip", encoding_errors="ignore")
    cols = {c.lower(): c for c in df.columns}
    ucol = cols.get("url") or cols.get("urls") or cols.get("link")
    lcol = cols.get("label") or cols.get("type") or cols.get("status") or cols.get("result")
    if ucol is None or lcol is None:
        sys.exit(f"Need url+label columns. Found: {list(df.columns)}")
    df = df.rename(columns={ucol: "url", lcol: "label"}).dropna(subset=["url", "label"])
    df["url"] = df["url"].astype(str).str.strip().str.slice(0, 500)
    if df["label"].dtype == object:
        df["label"] = df["label"].astype(str).str.lower().map(
            lambda v: 1 if v in ("1", "1.0", "phishing", "bad", "malicious", "phish", "yes") else
                      0 if v in ("0", "0.0", "legitimate", "good", "benign", "safe", "no") else None)
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)
    return df.drop_duplicates(subset=["url"]).reset_index(drop=True)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "urls.csv")
    out_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "extension", "model.json")

    df = load(path)
    n_pos = int((df["label"] == 1).sum())
    n_neg = len(df) - n_pos
    print(f"Loaded {len(df)} URLs | phishing={n_pos} legit={n_neg}")
    if n_pos == 0 or n_neg == 0:
        sys.exit("\n*** REFUSING TO TRAIN: dataset has only one class ***\n"
                 "    A phishing-only dataset produces a phishing-only model.\n"
                 "    Run build_dataset.py first (it adds legitimate URLs).\n")

    urls = df["url"].tolist()
    y = df["label"].to_numpy(dtype=np.float64)

    # ---- pass 1: document frequency -> vocabulary ----
    dfc = Counter()
    for u in urls:
        dfc.update(set(char_wb_ngrams(u)))
    kept = [(g, c) for g, c in dfc.items() if c >= MIN_DF]
    kept.sort(key=lambda kv: -kv[1])
    kept = kept[:MAX_FEATURES]
    vocab = {g: i for i, (g, _) in enumerate(kept)}
    V = len(vocab)
    n_docs = len(urls)
    print(f"Vocabulary: {V} char n-grams (from {len(dfc)} candidates)")

    # sklearn smooth_idf: ln((1+n)/(1+df)) + 1
    idf = np.array([math.log((1 + n_docs) / (1 + c)) + 1.0 for _, c in kept], dtype=np.float64)

    # ---- pass 2: sparse tf-idf matrix (CSR) ----
    indptr = np.zeros(n_docs + 1, dtype=np.int64)
    all_idx, all_val = [], []
    for i, u in enumerate(urls):
        counts = Counter()
        for g in char_wb_ngrams(u):
            j = vocab.get(g)
            if j is not None:
                counts[j] += 1
        if counts:
            js = np.fromiter(counts.keys(), dtype=np.int64, count=len(counts))
            w = (1.0 + np.log(np.fromiter(counts.values(), dtype=np.float64, count=len(counts)))) * idf[js]
            w /= (np.linalg.norm(w) or 1.0)
            all_idx.append(js)
            all_val.append(w)
        indptr[i + 1] = indptr[i] + len(counts)
    indices = np.concatenate(all_idx) if all_idx else np.zeros(0, dtype=np.int64)
    data = np.concatenate(all_val) if all_val else np.zeros(0)
    keep_rows = np.diff(indptr) > 0
    print(f"{int(keep_rows.sum())}/{n_docs} URLs have at least one known n-gram")

    docs = np.flatnonzero(keep_rows)
    rng = np.random.default_rng(42)
    docs = rng.permutation(docs)
    cut = int(len(docs) * 0.8)
    tr, te = docs[:cut], docs[cut:]

    def batch_view(rows):
        starts = indptr[rows]
        ends = indptr[rows + 1]
        lens = ends - starts
        flat = np.concatenate([np.arange(s, e) for s, e in zip(starts, ends)])
        seg = np.repeat(np.arange(len(rows)), lens)
        offsets = np.concatenate([[0], np.cumsum(lens)[:-1]]).astype(np.int64)
        return flat, seg, offsets

    w = np.zeros(V)
    b = 0.0
    mw, vw, mb, vb = np.zeros(V), np.zeros(V), 0.0, 0.0
    beta1, beta2, eps, t = 0.9, 0.999, 1e-8, 0

    for ep in range(EPOCHS):
        order = rng.permutation(tr)
        tot = 0.0
        for k in range(0, len(order), BATCH):
            rows = order[k:k + BATCH]
            flat, seg, offsets = batch_view(rows)
            zf = w[indices[flat]] * data[flat]
            zd = np.add.reduceat(zf, offsets) + b
            p = 1.0 / (1.0 + np.exp(-zd))
            yy = y[rows]
            tot += float(-(yy * np.log(p + 1e-12) + (1 - yy) * np.log(1 - p + 1e-12)).sum())
            g = (p - yy) / len(rows)
            gflat = g[seg] * data[flat]
            gw = np.bincount(indices[flat], weights=gflat, minlength=V) + LAM * w
            gb = float(g.sum())
            t += 1
            mw = beta1 * mw + (1 - beta1) * gw
            vw = beta2 * vw + (1 - beta2) * gw * gw
            mb = beta1 * mb + (1 - beta1) * gb
            vb = beta2 * vb + (1 - beta2) * gb * gb
            w -= LR * (mw / (1 - beta1 ** t)) / (np.sqrt(vw / (1 - beta2 ** t)) + eps)
            b -= LR * (mb / (1 - beta1 ** t)) / (math.sqrt(vb / (1 - beta2 ** t)) + eps)
        if ep % 5 == 0 or ep == EPOCHS - 1:
            print(f"epoch {ep:2d}  train logloss {tot / max(1, len(order)):.4f}")

    # ---- evaluation on the hold-out split ----
    def predict(rows):
        flat, seg, offsets = batch_view(rows)
        zd = np.add.reduceat(w[indices[flat]] * data[flat], offsets) + b
        return 1.0 / (1.0 + np.exp(-zd))

    p_te = predict(te)
    y_te = y[te]
    print("\n--- evaluation on the 20% hold-out split ---")
    print(f"{'thresh':>7} {'TPR (phish caught)':>20} {'FPR (legit flagged)':>21} {'precision':>10}")
    for th in (0.50, 0.80, 0.90, 0.95, 0.98):
        pred = p_te >= th
        tp = int((pred & (y_te == 1)).sum())
        fp = int((pred & (y_te == 0)).sum())
        print(f"{th:>7.2f} {tp / max(1, int((y_te == 1).sum())):>19.1%} "
              f"{fp / max(1, int((y_te == 0).sum())):>20.2%} {tp / max(1, tp + fp):>9.1%}")
    print(f"\nmedian p  legit={np.median(p_te[y_te == 0]):.4f}  phishing={np.median(p_te[y_te == 1]):.4f}")

    model = {
        "version": 2,
        "intercept": float(b),
        "terms": {g: [round(float(idf[i]), 5), round(float(w[i]), 5)] for g, i in vocab.items()},
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(model, f, separators=(",", ":"))
    print(f"Wrote {os.path.abspath(out_path)} with {len(model['terms'])} terms "
          f"({os.path.getsize(out_path) / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
