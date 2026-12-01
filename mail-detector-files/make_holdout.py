"""Export the exact hold-out split used by train_mail.py so analyzer.js can be
measured on emails the model has never seen."""
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from train_mail import load  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "training_data.csv")
df = load(src)
rng = np.random.default_rng(42)
order = rng.permutation(np.arange(len(df)))
te = order[int(len(df) * 0.8):]

import re  # noqa: E402
out = os.path.join(HERE, "mail_holdout.jsonl")
with open(out, "w", encoding="utf-8") as f:
    for i in te:
        t = str(df.iloc[int(i)]["text"])
        f.write(json.dumps({
            "text": t,
            "label": int(df.iloc[int(i)]["label"]),
            "urls": re.findall(r"https?://\S+", t)[:5],
        }) + "\n")
print(f"wrote {out}: {len(te)} emails (legit {int((df.iloc[te]['label'] == 0).sum())}, phish {int((df.iloc[te]['label'] == 1).sum())})")
