import os, re, csv, sys, random, mailbox, email, html
from email import policy
import pandas as pd

# ----------------------------- EDIT THIS -----------------------------
# (path, label, max_per_class)
#   label 1 = phishing, 0 = legitimate, None = use the file's own 'label' column
#   max_per_class caps how many emails are taken for each label from that file
SOURCES = [
    ("phishing-mail-data/Nazario_5.csv",     1,    3000),   # all phishing
    ("phishing-mail-data/CEAS_08.csv",       None, 2000),   # has BOTH labels, uses its own column
    ("legitimate-mail-data/emails.csv",      0,    4000),   # Enron (500k rows) -> subsampled
]
OUT = "training_data.csv"
TEXT_COLUMNS = ["text", "body", "email_text", "Email Text", "content"]
MIN_CHARS = 30
MAX_CHARS = 5000
SEED = 42
# ---------------------------------------------------------------------

random.seed(SEED)


def html_to_text(s):
    s = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    return html.unescape(s)


def clean(text):
    # cut forwarded/replied chains
    text = re.split(r"-{3,}\s*(Original Message|Forwarded by)", text, flags=re.I)[0]
    lines = [l for l in text.splitlines() if not l.lstrip().startswith(">")]
    text = " ".join(lines)
    text = re.sub(r"https?://\S+", lambda m: m.group(0), text)  # keep URLs, they are signal
    text = re.sub(r"\s+", " ", text).strip()
    return text[:MAX_CHARS]


def msg_to_text(msg):
    subject = str(msg.get("subject", "") or "")
    body = ""
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
        if part is not None:
            body = part.get_content()
            if part.get_content_type() == "text/html":
                body = html_to_text(body)
    except Exception:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode("utf-8", errors="ignore")
    return clean(f"{subject}. {body}")


def parse_raw(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="ignore")
    return msg_to_text(email.message_from_bytes(raw, policy=policy.default))


def read_folder(path, limit):
    files = []
    for root, _, names in os.walk(path):
        for n in names:
            if n.startswith(".") or n in ("cmds",):
                continue
            files.append(os.path.join(root, n))
    random.shuffle(files)
    out = []
    for f in files:
        if len(out) >= limit * 2:   # read extra, some will be filtered
            break
        try:
            with open(f, "rb") as fh:
                out.append(parse_raw(fh.read()))
        except Exception:
            continue
    return out


def read_mbox(path, limit):
    out = []
    try:
        box = mailbox.mbox(path)
        keys = list(box.keys())
        random.shuffle(keys)
        for k in keys[: limit * 2]:
            try:
                out.append(msg_to_text(email.message_from_bytes(box.get_bytes(k), policy=policy.default)))
            except Exception:
                continue
    except Exception as e:
        print("  mbox error:", e)
    return out


def col(df, *names):
    low = {c.lower(): c for c in df.columns}
    for n in names:
        if n.lower() in low:
            return low[n.lower()]
    return None


def read_csv(path, label, limit):
    """Returns list of (text, label)."""
    df = pd.read_csv(path, on_bad_lines="skip", encoding_errors="ignore")
    print(f"  columns: {list(df.columns)}")
    lab_col = col(df, "label")
    if label is None:
        if lab_col is None:
            sys.exit(f"{path}: label=None but no 'label' column found")
        df["_label"] = pd.to_numeric(df[lab_col], errors="coerce")
        df = df.dropna(subset=["_label"])
        df["_label"] = df["_label"].astype(int)
        print(f"  label counts in file: {df['_label'].value_counts().to_dict()}")
    else:
        df["_label"] = label

    # take up to `limit` per label, then convert to text
    parts = [g.sample(n=min(len(g), limit * 2), random_state=SEED) for _, g in df.groupby("_label")]
    df = pd.concat(parts)

    msg_col, subj_col, body_col = col(df, "message"), col(df, "subject"), col(df, "body")
    out = []
    for _, r in df.iterrows():
        if msg_col:                                   # raw emails (Kaggle Enron)
            t = parse_raw(str(r[msg_col]))
        elif body_col:                                # subject + body columns (CEAS, Nazario)
            subj = "" if not subj_col or pd.isna(r[subj_col]) else str(r[subj_col])
            body = "" if pd.isna(r[body_col]) else str(r[body_col])
            if "<" in body and ">" in body:
                body = html_to_text(body)
            t = clean(f"{subj}. {body}")
        else:
            c = next((c for c in TEXT_COLUMNS if c in df.columns), None)
            if c is None:
                sys.exit(f"{path}: no text column found. Columns: {list(df.columns)}")
            t = clean(str(r[c]))
        out.append((t, int(r["_label"])))
    return out


def load(path, label, limit):
    if os.path.isdir(path):
        return [(t, label) for t in read_folder(path, limit)]
    if path.lower().endswith(".csv"):
        return read_csv(path, label, limit)
    return [(t, label) for t in read_mbox(path, limit)]


rows, seen = [], set()
for path, label, limit in SOURCES:
    if not os.path.exists(path):
        print(f"SKIP (not found): {path}")
        continue
    print(path)
    kept = {}
    for t, lab in load(path, label, limit):
        if kept.get(lab, 0) >= limit or len(t) < MIN_CHARS or t in seen:
            continue
        seen.add(t)
        rows.append((t, lab))
        kept[lab] = kept.get(lab, 0) + 1
    print(f"  kept: {kept}")

if not rows:
    sys.exit("No emails loaded. Check SOURCES paths.")

random.shuffle(rows)
with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["text", "label"])
    w.writerows(rows)

phish = sum(l for _, l in rows)
print(f"\nWrote {OUT}: {len(rows)} emails | phishing={phish} legit={len(rows) - phish} "
      f"(phishing share {phish / len(rows):.0%})")
