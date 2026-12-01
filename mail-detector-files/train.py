"""
Train an email phishing text classifier and export it as model.json
for the Chrome extension.

Usage:
    pip install scikit-learn pandas
    python train.py training_data.csv [model_path]

training_data.csv needs two columns:
    text   - subject + body of the email (plain text)
    label  - 1 = phishing, 0 = legitimate

Why this version reports more than accuracy: a phishing filter that catches
everything scores 100% "accuracy" on a corpus where 60% of mail is phishing,
and a filter that blocks everything scores 0% false positives on a clean day.
What actually matters is the pair (mis-detections, false alarms) at the
threshold the extension uses - WARN = 50.

If scikit-learn will not install (no wheel for your Python version, no
compiler), use train_mail.py: same model format, numpy only, plus calibration.
"""
import sys, json, os
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

# IMPORTANT: these settings must match tokenize()/mlScore() in analyzer.js
VEC = dict(
    lowercase=True,
    token_pattern=r"(?u)\b\w\w+\b",
    ngram_range=(1, 2),
    max_features=20000,
    min_df=3,
    sublinear_tf=True,
    norm="l2",
)

path = sys.argv[1] if len(sys.argv) > 1 else "training_data.csv"
out_path = sys.argv[2] if len(sys.argv) > 2 else "model.json"

df = pd.read_csv(path, on_bad_lines="skip", encoding_errors="ignore").dropna(subset=["text", "label"])
df["text"] = df["text"].astype(str).str.slice(0, 5000)
df["label"] = df["label"].astype(int)
df = df.drop_duplicates(subset=["text"])

n_pos = int((df["label"] == 1).sum())
n_neg = len(df) - n_pos
print(f"Loaded {len(df)} emails | phishing={n_pos} legit={n_neg}")
if n_pos == 0 or n_neg == 0:
    sys.exit("REFUSING TO TRAIN: dataset has only one class. "
             "A phishing-only corpus produces a model that flags everything.")

X_tr, X_te, y_tr, y_te = train_test_split(
    df["text"], df["label"], test_size=0.2, stratify=df["label"], random_state=42
)

vec = TfidfVectorizer(**VEC)
Xtr = vec.fit_transform(X_tr)
clf = LogisticRegression(max_iter=2000, C=1.0, class_weight="balanced")
clf.fit(Xtr, y_tr)

p_te = clf.predict_proba(vec.transform(X_te))[:, 1]
y = y_te.to_numpy()
print(f"\n{'thresh':>7} {'TPR (phish caught)':>20} {'FPR (legit flagged)':>21}")
for t in (0.50, 0.75, 0.90):
    pred = p_te >= t
    print(f"{t:>7.2f} {pred[y == 1].mean():>19.1%} {pred[y == 0].mean():>20.1%}")
print(f"median p  legit={np.median(p_te[y == 0]):.4f}  phishing={np.median(p_te[y == 1]):.4f}")

coef = clf.coef_[0]
model = {
    "intercept": float(clf.intercept_[0]),
    "terms": {t: [round(float(vec.idf_[i]), 5), round(float(coef[i]), 5)]
              for t, i in vec.vocabulary_.items()},
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(model, f, separators=(",", ":"))
print(f"Wrote {os.path.abspath(out_path)} with {len(model['terms'])} terms")
print("Note: no Platt block. analyzer.js falls back to the raw probability; "
      "run train_mail.py if you want calibrated scores.")
