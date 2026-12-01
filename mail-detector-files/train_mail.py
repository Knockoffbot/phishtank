"""
Dependency-free (numpy only) trainer for the email model, producing the same
model.json format as train.py - plus a Platt calibration step.

    python train_mail.py training_data.csv [out_model_path]

Why calibration: the raw logistic score is over-confident on e-mails that were
not in the training set (a legitimate newsletter full of "alert"/"account"/
"click" wording can score 0.96). analyzers that use a probability as the risk
score then flag ordinary mail. Platt scaling fits a 1-D logistic regression on
a held-out split so P(phishing) means what it says; model.json then carries
{"platt": [a, b]} and analyzer.js applies sigmoid(a*logit(p) + b).

Tokenisation matches tokenize() in analyzer.js:
    lowercase, tokens matching \\b\\w\\w+\\b (ASCII, like JS's \\w), plus
    adjacent-token bigrams joined with a single space,
    TfidfVectorizer(ngram_range=(1,2), min_df=3, max_features=20000,
                    sublinear_tf=True, norm="l2", smooth_idf=True).
"""
import json
import math
import os
import re
import sys
from collections import Counter

import numpy as np
import pandas as pd

TOKEN_RE = re.compile(r"\b\w\w+\b", re.ASCII)
MAX_FEATURES, MIN_DF = 20000, 3
LAM = 1.2e-4     # L2 (a bit stronger than sklearn's C=1: this data overfits easily)
EPOCHS, BATCH, LR = 30, 256, 0.05


def tokenize(text):
    toks = TOKEN_RE.findall(text.lower())
    out = list(toks)
    out.extend(toks[i] + " " + toks[i + 1] for i in range(len(toks) - 1))
    return out


def load(path):
    df = pd.read_csv(path, on_bad_lines="skip", encoding_errors="ignore")
    low = {c.lower(): c for c in df.columns}
    ucol = low.get("text") or low.get("body") or low.get("email_text") or low.get("content")
    lcol = low.get("label")
    if ucol is None or lcol is None:
        sys.exit(f"Need text+label columns. Found: {list(df.columns)}")
    df = df.rename(columns={ucol: "text", lcol: "label"}).dropna(subset=["text", "label"])
    df["text"] = df["text"].astype(str).str.slice(0, 5000)
    df["label"] = df["label"].astype(int)
    return df.drop_duplicates(subset=["text"]).reset_index(drop=True)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "training_data.csv")
    out_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, "model.json")

    df = load(path)
    n_pos = int((df["label"] == 1).sum())
    n_neg = len(df) - n_pos
    print(f"Loaded {len(df)} emails | phishing={n_pos} legit={n_neg}")
    if n_pos == 0 or n_neg == 0:
        sys.exit("REFUSING TO TRAIN: dataset has only one class.")

    docs = [tokenize(t) for t in df["text"]]
    y = df["label"].to_numpy(np.float64)

    dfc = Counter()
    for toks in docs:
        dfc.update(set(toks))
    kept = [(g, c) for g, c in dfc.items() if c >= MIN_DF and (g.islower() or " " in g)]
    kept.sort(key=lambda kv: -kv[1])
    kept = kept[:MAX_FEATURES]
    vocab = {g: i for i, (g, _) in enumerate(kept)}
    V, n_docs = len(vocab), len(docs)
    print(f"Vocabulary: {V} unigrams+bigrams")

    idf = np.array([math.log((1 + n_docs) / (1 + c)) + 1.0 for _, c in kept])

    indptr = np.zeros(n_docs + 1, dtype=np.int64)
    all_idx, all_val = [], []
    for i, toks in enumerate(docs):
        counts = Counter()
        for t in toks:
            j = vocab.get(t)
            if j is not None:
                counts[j] += 1
        if counts:
            js = np.fromiter(counts.keys(), dtype=np.int64, count=len(counts))
            w = (1.0 + np.log(np.fromiter(counts.values(), np.float64, count=len(counts)))) * idf[js]
            w /= (np.linalg.norm(w) or 1.0)
            all_idx.append(js); all_val.append(w)
        indptr[i + 1] = indptr[i] + len(counts)
    indices = np.concatenate(all_idx)
    data = np.concatenate(all_val)

    rng = np.random.default_rng(42)
    order = rng.permutation(np.arange(n_docs))
    cut = int(n_docs * 0.8)
    tr, te = order[:cut], order[cut:]

    def view(rows):
        starts, ends = indptr[rows], indptr[rows + 1]
        lens = ends - starts
        flat = np.concatenate([np.arange(s, e) for s, e in zip(starts, ends)])
        seg = np.repeat(np.arange(len(rows)), lens)
        offs = np.concatenate([[0], np.cumsum(lens)[:-1]]).astype(np.int64)
        return flat, seg, offs

    def logits(rows, w, b):
        flat, seg, offs = view(rows)
        return np.add.reduceat(w[indices[flat]] * data[flat], offs) + b

    w = np.zeros(V); b = 0.0
    mw, vw, mb, vb = np.zeros(V), np.zeros(V), 0.0, 0.0
    beta1, beta2, eps, t = 0.9, 0.999, 1e-8, 0

    for ep in range(EPOCHS):
        perm = rng.permutation(tr)
        tot = 0.0
        for k in range(0, len(perm), BATCH):
            rows = perm[k:k + BATCH]
            flat, seg, offs = view(rows)
            zd = np.add.reduceat(w[indices[flat]] * data[flat], offs) + b
            p = 1 / (1 + np.exp(-zd))
            yy = y[rows]
            tot += float(-(yy * np.log(p + 1e-12) + (1 - yy) * np.log(1 - p + 1e-12)).sum())
            g = (p - yy) / len(rows)
            gw = np.bincount(indices[flat], weights=g[seg] * data[flat], minlength=V) + LAM * w
            gb = float(g.sum())
            t += 1
            mw = beta1 * mw + (1 - beta1) * gw; vw = beta2 * vw + (1 - beta2) * gw * gw
            mb = beta1 * mb + (1 - beta1) * gb; vb = beta2 * vb + (1 - beta2) * gb * gb
            w -= LR * (mw / (1 - beta1 ** t)) / (np.sqrt(vw / (1 - beta2 ** t)) + eps)
            b -= LR * (mb / (1 - beta1 ** t)) / (math.sqrt(vb / (1 - beta2 ** t)) + eps)
        if ep % 10 == 0 or ep == EPOCHS - 1:
            print(f"epoch {ep:2d}  train logloss {tot / max(1, len(perm)):.4f}")

    # ---- hold-out evaluation + Platt calibration ----
    z_te = logits(te, w, b)
    p_te = 1 / (1 + np.exp(-z_te))
    y_te = y[te]
    print("\n--- hold-out (20%) before calibration ---")
    print(f"{'thresh':>7} {'TPR':>8} {'FPR':>8}")
    for th in (0.5, 0.75, 0.9):
        pred = p_te >= th
        print(f"{th:>7.2f} {pred[y_te == 1].mean():>7.1%} {pred[y_te == 0].mean():>7.1%}")
    print(f"median p  legit={np.median(p_te[y_te == 0]):.4f}  phish={np.median(p_te[y_te == 1]):.4f}")

    # Platt: fit p -> q with gradient descent on the hold-out logits
    a, c = 1.0, 0.0
    for _ in range(4000):
        q = 1 / (1 + np.exp(-(a * z_te + c)))
        ga = float(((q - y_te) * z_te).mean()) + 1e-4 * a
        gc = float((q - y_te).mean())
        a -= 0.5 * ga
        c -= 0.5 * gc
    q_te = 1 / (1 + np.exp(-(a * z_te + c)))
    print(f"Platt a={a:.4f} b={c:.4f}")
    print("--- after calibration ---")
    for th in (0.5, 0.75, 0.9):
        pred = q_te >= th
        print(f"{th:>7.2f} TPR {pred[y_te == 1].mean():>7.1%}  FPR {pred[y_te == 0].mean():>7.1%}")
    print(f"median q  legit={np.median(q_te[y_te == 0]):.4f}  phish={np.median(q_te[y_te == 1]):.4f}")

    model = {
        "version": 2,
        "intercept": float(b),
        "platt": [round(float(a), 6), round(float(c), 6)],
        "terms": {g: [round(float(idf[i]), 5), round(float(w[i]), 5)] for g, i in vocab.items()},
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(model, f, separators=(",", ":"))
    print(f"Wrote {os.path.abspath(out_path)} with {len(model['terms'])} terms "
          f"({os.path.getsize(out_path) / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
