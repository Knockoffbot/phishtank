// ---------- ML inference ----------
// Mirrors sklearn TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5),
// sublinear_tf=True, norm="l2") + LogisticRegression.predict_proba.
let MODEL = null;
let TRUSTED = null;

async function loadAssets() {
  if (!MODEL) {
    try {
      const res = await fetch(chrome.runtime.getURL("model.json"));
      if (!res.ok) throw new Error("HTTP " + res.status);
      MODEL = await res.json();
    } catch (e) {
      console.warn("[url-phish] model.json unavailable, running rules-only", e);
      MODEL = { missing: true };
    }
  }
  if (!TRUSTED) {
    try {
      const res = await fetch(chrome.runtime.getURL("trusted.json"));
      if (!res.ok) throw new Error("HTTP " + res.status);
      const data = await res.json();
      const list = Array.isArray(data) ? data : data.domains || [];
      TRUSTED = new Set(list.map(d => String(d).toLowerCase()));
    } catch (e) {
      console.warn("[url-phish] trusted.json unavailable, skipping allow-list", e);
      TRUSTED = new Set();
    }
  }
  return { MODEL, TRUSTED };
}

// sklearn's char_wb: split on whitespace, pad each chunk with " " on both sides,
// then take every contiguous substring of length 3..5 (word-boundary char n-grams).
function charWbNgrams(text) {
  const out = [];
  const words = text.toLowerCase().split(/\s+/).filter(Boolean);
  for (const w of words) {
    const padded = " " + w + " ";
    for (let n = 3; n <= 5; n++) {
      for (let i = 0; i + n <= padded.length; i++) out.push(padded.slice(i, i + n));
    }
  }
  return out;
}

// Returns { p, coverage } where p = P(phishing) from the model, or null when
// the model has nothing meaningful to say (missing model, or a URL made of
// character n-grams the model never saw during training).
function mlScore(url) {
  if (!MODEL || MODEL.missing || !MODEL.terms) return null;
  const grams = charWbNgrams(url.slice(0, 500));
  if (!grams.length) return null;

  const counts = new Map();
  let known = 0;
  for (const g of grams) {
    if (Object.prototype.hasOwnProperty.call(MODEL.terms, g)) {
      known++;
      counts.set(g, (counts.get(g) || 0) + 1);
    }
  }
  if (counts.size === 0) return null;

  let norm = 0;
  const vals = [];
  for (const [g, c] of counts) {
    const [idf, coef] = MODEL.terms[g];
    const w = (1 + Math.log(c)) * idf; // sublinear_tf
    vals.push([w, coef]);
    norm += w * w;
  }
  norm = Math.sqrt(norm) || 1;
  let z = MODEL.intercept;
  for (const [w, coef] of vals) z += (w / norm) * coef;
  return { p: 1 / (1 + Math.exp(-z)), coverage: known / grams.length };
}

// ---------- Hybrid score ----------
const WARN = 50, DANGER = 75;

// Measured on 4000 legitimate URLs on domains the model never trained on
// (Tranco ranks > 120k) and 4000 PhishTank URLs:
//   treat the model as evidence only above P_LO ...
//   ... full strength at P_HI
//   -> 0.70% of legitimate URLs flagged, 86.5% of phishing caught.
// Below P_LO the model contributes nothing on its own: ordinary long-tail
// domains ("my-random-shop-name.example") get moderately high scores from a
// character-level model, so a 50-80% guess is not worth a warning. Rule hits
// and VirusTotal still escalate on their own.
const P_LO = 0.93, P_HI = 0.995;
const MIN_COVERAGE = 0.15;
const clamp01 = x => Math.max(0, Math.min(1, x));

async function analyzeUrl(url, vt = null) {
  await loadAssets();
  const rules = checkUrl(url, TRUSTED);
  const ml = rules.trusted ? null : mlScore(url);
  const p = ml ? ml.p : null;
  const reasons = [...rules.reasons];

  let score = rules.score;

  if (rules.trusted) {
    reasons.push("Domain is on the trusted-popularity allow-list (reputation)");
  } else if (p !== null && ml.coverage >= MIN_COVERAGE) {
    const t = clamp01((p - P_LO) / (P_HI - P_LO));
    if (t > 0) {
      // Combine model and rule evidence as independent probabilities (noisy-OR)
      // so the full 0..100 range stays reachable.
      const ruleRisk = Math.min(score, 100) / 100;
      score = 100 * (1 - (1 - t) * (1 - ruleRisk));
      if (p >= 0.90) {
        reasons.push(`URL text resembles known phishing URLs (model ${(p * 100).toFixed(0)}% confident)`);
      }
    }
  }

  let vtMax = 0;
  const vtLine = (() => {
    if (!vt) return null;
    if (vt.error) return `VirusTotal: could not be checked (${vt.error})`;
    if (vt.stats === null) return "VirusTotal: not in their database yet (unknown, not the same as clean)";
    const st = vt.stats;
    vtMax = st.malicious || 0;
    const total = (st.malicious || 0) + (st.suspicious || 0) + (st.harmless || 0) + (st.undetected || 0);
    return `VirusTotal: ${st.malicious} malicious, ${st.suspicious} suspicious out of ${total} engines` +
      (st.malicious + st.suspicious === 0 ? " (clean)" : "");
  })();
  if (vtLine) reasons.push(vtLine);

  if (vtMax >= 5) score = Math.max(score, DANGER);
  else if (vtMax >= 3) score = Math.max(score, WARN + 15);
  else if (vtMax >= 1) score = Math.max(score, WARN);

  score = Math.max(0, Math.min(score, 100));
  const level = score >= DANGER ? "danger" : score >= WARN ? "warn" : "safe";
  return {
    score: Math.round(score), level, reasons,
    detail: `model ${p === null ? "n/a" : (p * 100).toFixed(0) + "%"} · rule points ${rules.score}` +
      `${rules.trusted ? " · trusted domain" : ""}${vt ? " · VirusTotal checked" : ""}`,
  };
}
