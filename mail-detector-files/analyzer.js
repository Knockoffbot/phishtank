// ---------- ML inference (mirrors sklearn TfidfVectorizer + LogisticRegression) ----------
// model.json = { intercept, terms: {token: [idf, coef]}, platt: [a, b] }
//   terms  : char/token weights exported by train_mail.py (or train.py)
//   platt  : optional Platt calibration. The raw logistic score is over-confident
//            on mail it has not seen (an ordinary newsletter can score 0.96), so
//            q = sigmoid(a * logit(p) + b) is what we actually report.
let MODEL = null;

async function loadModel() {
  if (MODEL) return MODEL;
  try {
    const res = await fetch(chrome.runtime.getURL("model.json"));
    if (!res.ok) throw new Error("HTTP " + res.status);
    MODEL = await res.json();
  } catch (e) {
    console.warn("[phish] model.json not found, running rules-only", e);
    MODEL = { missing: true };
  }
  return MODEL;
}

function tokenize(text) {
  // must match tokenize() in train_mail.py / token_pattern r"(?u)\b\w\w+\b" + ngram_range (1,2)
  const toks = (text.toLowerCase().match(/\b\w\w+\b/g) || []);
  const out = toks.slice();
  for (let i = 0; i < toks.length - 1; i++) out.push(toks[i] + " " + toks[i + 1]);
  return out;
}

// calibrated P(phishing) in 0..1, or null when the model cannot say anything
function mlScore(text) {
  if (!MODEL || MODEL.missing || !MODEL.terms) return null;
  const counts = new Map();
  for (const t of tokenize(text.slice(0, 5000))) {
    // hasOwnProperty: a token like "constructor" or "__proto__" would otherwise
    // resolve to an Object.prototype member and throw when destructured.
    if (Object.prototype.hasOwnProperty.call(MODEL.terms, t)) {
      counts.set(t, (counts.get(t) || 0) + 1);
    }
  }
  if (counts.size === 0) return null;

  let norm = 0;
  const vals = [];
  for (const [t, c] of counts) {
    const [idf, coef] = MODEL.terms[t];
    const w = (1 + Math.log(c)) * idf; // sublinear tf * idf
    vals.push([w, coef]);
    norm += w * w;
  }
  norm = Math.sqrt(norm) || 1;
  let z = MODEL.intercept;
  for (const [w, coef] of vals) z += (w / norm) * coef;

  if (Array.isArray(MODEL.platt)) {
    const [a, b] = MODEL.platt;
    z = a * z + b;
  }
  return 1 / (1 + Math.exp(-z)); // probability of phishing
}

// ---------- Link rewriters (security gateways / click trackers) ----------
// These wrap real links and redirect to them. Links through them are unwrapped when
// the destination can be read, and otherwise skipped by the mismatch rule and VirusTotal.
const GATEWAY_RE = /(^|\.)(safelinks\.protection\.outlook\.com|urldefense\.(proofpoint\.)?com|mimecast\.com|esvalabs\.com|cudasvc\.com|sendgrid\.net|list-manage\.com|mandrillapp\.com|mailchi\.mp|hubspotlinks\.com)$/i;
function isGatewayHost(h) { return GATEWAY_RE.test(h); }

function unwrapLink(href) {
  let u;
  try { u = new URL(href); } catch { return href; }
  const isHttp = s => /^https?:\/\//i.test(s || "");
  // Proofpoint v3: urldefense.com/v3/__<url>__;...
  let m = href.match(/urldefense\.com\/v3\/__(.+?)__;/);
  if (m && isHttp(m[1])) return m[1];
  // Proofpoint v2: u= with '-' for '%' and '_' for '/'
  if (/urldefense\.proofpoint\.com$/i.test(u.hostname) && u.searchParams.get("u")) {
    try { const d = decodeURIComponent(u.searchParams.get("u").replace(/-/g, "%").replace(/_/g, "/")); if (isHttp(d)) return d; } catch {}
  }
  // Google redirect + common gateways that carry the target in a query parameter
  if ((u.hostname === "www.google.com" && u.pathname === "/url") || isGatewayHost(u.hostname)) {
    for (const k of ["q", "url", "u", "target", "link", "redirect"]) {
      const v = u.searchParams.get(k);
      if (isHttp(v)) return v;
    }
  }
  return href;
}

// ---------- Rule signals ----------
const FREE_MAIL = /(gmail|yahoo|outlook|hotmail|aol|proton|icloud)\./i;
const BRANDS = ["paypal", "amazon", "microsoft", "apple", "google", "netflix", "bank", "dhl", "fedex", "irs", "docusign"];
const BAD_EXT = /\.(exe|scr|bat|cmd|js|vbs|iso|img|hta|html?|lnk|jar)$/i;
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|bat|js|vbs|html?)$/i;
const MACRO_EXT = /\.(docm|xlsm|pptm)$/i;

function domainOf(addr) { return (addr.split("@")[1] || "").toLowerCase(); }
const TWO_LEVEL = new Set(["co.uk","org.uk","ac.uk","gov.uk","com.au","co.in","net.in","org.in","bank.in","gov.in","ac.in","co.jp","com.br","co.nz","co.za","com.sg","com.cn"]);
function rootDomain(host) {
  const p = host.toLowerCase().split(".");
  if (p.length <= 2) return host.toLowerCase();
  const last2 = p.slice(-2).join(".");
  return TWO_LEVEL.has(last2) ? p.slice(-3).join(".") : last2;
}

// ---------- Trusted senders (EDIT THIS LIST: add your banks/services) ----------
const TRUSTED_DOMAINS = new Set([
  "google.com", "googlemail.com", "youtube.com", "kaggle.com", "github.com",
  "microsoft.com", "apple.com", "amazon.com", "linkedin.com",
  "bankofbaroda.bank.in", "bankofbaroda.in", "adobe.com",
]);

// true if every link goes to the sender's own domain or another trusted domain
function linksConsistent(email, senderRoot) {
  for (const l of email.links) {
    let host;
    try { host = new URL(l.href).hostname; } catch { continue; }
    if (!host) continue;                       // mailto:, tel:
    if (isGatewayHost(host)) continue;         // undecoded security-gateway wrapper
    const r = rootDomain(host);
    if (r !== senderRoot && !TRUSTED_DOMAINS.has(r)) return false;
  }
  return true;
}

// external link hosts that still need verifying (not sender domain, not trusted, not a gateway wrapper)
function untrustedHosts(email, senderRoot) {
  const out = new Set();
  for (const l of email.links) {
    let host;
    try { host = new URL(l.href).hostname; } catch { continue; }
    if (!host || isGatewayHost(host)) continue;
    const r = rootDomain(host);
    if (r !== senderRoot && !TRUSTED_DOMAINS.has(r)) out.add(host);
  }
  return [...out];
}

const WARN = 50, DANGER = 75;   // score thresholds (tune these)

// Calibrated probability -> 0..100 risk.
// Measured on a held-out split of the training corpus (see training/README):
//   q >= 0.79  ~ 1.2% of legitimate mail, ~77% of phishing  -> warn
//   q >= 0.885 ~ 0.7% of legitimate mail, ~70% of phishing  -> danger
// A raw q is NOT the risk: at q = 0.5 the model is only half convinced, and
// half the training corpus is phishing, so 0.5 means "no better than a coin flip".
const Q_LO = 0.70, Q_HI = 0.98;
function riskFromProbability(q) {
  if (q === null) return null;
  const t = Math.max(0, Math.min(1, (q - Q_LO) / (Q_HI - Q_LO)));
  return 100 * t;
}

function ruleSignals(email) {
  const reasons = [];
  let pts = 0;
  let strong = false;   // a single high-confidence red flag (spoofing, link mismatch, bad attachment)
  const add = (p, r) => { pts += p; reasons.push(r); if (p >= 25) strong = true; };

  const fromDomain = domainOf(email.senderEmail);
  const name = (email.senderName || "").toLowerCase();

  // Display-name brand impersonation
  for (const b of BRANDS) {
    if (name.includes(b) && !fromDomain.includes(b)) {
      add(30, `Sender name mentions "${b}" but address is from ${fromDomain}`);
      break;
    }
  }
  if (FREE_MAIL.test(fromDomain) && /(support|security|billing|helpdesk|team|service)/i.test(name))
    add(15, "Official-sounding sender using a free email provider");

  // Lookalike digits/letters in domain (paypa1, micr0soft)
  if (/[a-z][01][a-z]/.test(fromDomain.split(".")[0]) && BRANDS.some(b => fromDomain.replace(/0/g, "o").replace(/1/g, "l").includes(b)))
    add(30, `Sender domain looks like a spoofed brand (${fromDomain})`);

  // Links
  let worstLink = 0;
  const seen = new Set();
  for (const l of email.links) {
    let u;
    try { u = new URL(l.href); } catch { continue; }
    if (!/^https?:$/.test(u.protocol)) continue;          // skip mailto:, tel:
    const host = u.hostname;
    if (isGatewayHost(host)) continue;                    // wrapper we could not decode: not evidence either way
    // only compare when the visible text is itself a URL/domain (not an email address or a sentence)
    const m = (l.text || "").trim().match(/^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[\/:?#]\S*)?$/i);
    if (m && rootDomain(m[1].toLowerCase()) !== rootDomain(host) && !seen.has(host)) {
      add(25, `Link shows "${m[1]}" but goes to ${host}`);
      seen.add(host);
    }
    const r = checkUrl(l.href); // <-- your rule-based URL detector
    if (r.score > worstLink) { worstLink = r.score; }
    if (r.score >= 40) reasons.push(`Suspicious link ${host}: ${r.reasons.join(", ")}`);
  }
  pts += worstLink * 0.4;

  // Attachments
  for (const a of email.attachments) {
    if (DOUBLE_EXT.test(a)) add(35, `Double-extension attachment: ${a}`);
    else if (BAD_EXT.test(a)) add(25, `Risky attachment type: ${a}`);
    else if (MACRO_EXT.test(a)) add(15, `Macro-enabled Office file: ${a}`);
  }

  // Urgency / credential language (supporting evidence, ML does the heavy lifting)
  const t = (email.subject + " " + email.body).toLowerCase();
  if (/(verify|confirm|update).{0,30}(account|password|payment|billing)/.test(t)) add(10, "Asks to verify account/payment details");
  if (/(within 24 hours|immediately|suspended|final notice|act now)/.test(t)) add(8, "Urgent or threatening language");
  if (/gift ?card/.test(t)) add(15, "Mentions gift cards");

  return { points: Math.min(pts, 100), reasons, strong };
}

// ---------- Hybrid score ----------
async function analyzeEmail(email, vt = null, opts = {}) {
  await loadModel();
  const rules = ruleSignals(email);

  // VirusTotal results: { url: {malicious, suspicious, ...} | null }
  let vtMax = 0;
  const vtLines = [];   // one human-readable line per link looked up
  if (vt) {
    for (const [url, st] of Object.entries(vt)) {
      let host = url; try { host = new URL(url).hostname; } catch {}
      if (st === null) { vtLines.push(`${host}: not in VirusTotal's database yet (unknown, not the same as clean)`); continue; }
      if (st.error) {
        vtLines.push(`${host}: could not be checked (${st.error === "rate_limited" ? "rate limit reached, reopen the email in a minute" : st.error})`);
        continue;
      }
      const total = (st.malicious || 0) + (st.suspicious || 0) + (st.harmless || 0) + (st.undetected || 0) + (st.timeout || 0);
      vtLines.push(`${host}: ${st.malicious} malicious, ${st.suspicious} suspicious out of ${total} engines` + (st.malicious + st.suspicious === 0 ? " (clean)" : ""));
      vtMax = Math.max(vtMax, st.malicious || 0);
      if (st.malicious >= 3) { rules.points += 60; rules.reasons.unshift(`VirusTotal: ${st.malicious} engines flag the link to ${host} as malicious`); }
      else if (st.malicious >= 1) { rules.points += 25; rules.reasons.unshift(`VirusTotal: ${st.malicious} engine(s) flag the link to ${host}`); }
      else if (st.suspicious >= 1) { rules.points += 10; rules.reasons.push(`VirusTotal: ${st.suspicious} engine(s) call the link to ${host} suspicious`); }
    }
    rules.points = Math.min(rules.points, 100);
  }
  const p = mlScore(email.subject + "\n" + email.body);
  const reasons = [...rules.reasons];
  const notes = [];

  const senderRoot = rootDomain(domainOf(email.senderEmail));
  // Trust levels (sender must be on the trusted list and no rule/VirusTotal red flags):
  //  1. every link is on the sender's domain or another trusted domain -> trusted
  //  2. some links are external, but VirusTotal says all of them are clean -> trusted
  //  3. external links are still being looked up (opts.vtPending) -> provisionally trusted
  const senderOk = TRUSTED_DOMAINS.has(senderRoot) && rules.points < 20;
  const external = senderOk ? untrustedHosts(email, senderRoot) : [];
  let trusted = false, trustNote = "";
  if (senderOk && external.length === 0) {
    trusted = true;
    trustNote = `Sender and all links belong to trusted domain ${senderRoot}`;
  } else if (senderOk && vt) {
    const hostOf = u => { try { return new URL(u).hostname; } catch { return u; } };
    const verdict = {};
    for (const [u, st] of Object.entries(vt)) verdict[hostOf(u)] = st;
    const allClean = external.every(h => { const verdictSt = verdict[h]; return verdictSt && !verdictSt.error && !verdictSt.malicious && !verdictSt.suspicious; });
    if (allClean) {
      trusted = true;
      trustNote = `Trusted sender ${senderRoot}; external link${external.length > 1 ? "s" : ""} (${external.join(", ")}) clean on VirusTotal`;
    }
  } else if (senderOk && opts.vtPending) {
    trusted = true;
    trustNote = `Trusted sender ${senderRoot}; waiting for VirusTotal to verify external links…`;
  }

  // ---- fusion -------------------------------------------------------------
  // risk = model probability rescaled to 0..100, then combined with the rule
  // evidence as independent probabilities (noisy-OR). This keeps the full
  // 0..100 range reachable - the previous 0.6*ML + 0.4*rules blend capped the
  // score at 60 for a link-less email, so "danger" (75) was mathematically
  // impossible and anything the model rated 0.6-0.83 was waved through.
  let score;
  const mlRisk = riskFromProbability(p);
  if (mlRisk === null) {
    score = rules.points;
  } else {
    const ruleRisk = Math.min(rules.points, 100) / 100;
    score = 100 * (1 - (1 - mlRisk / 100) * (1 - ruleRisk));
    if (trusted) {
      score *= 0.35;                 // trusted sender: downgrade, don't erase
      notes.push(trustNote);
    }
    if (rules.strong) score = Math.max(score, WARN);   // a hard red flag always warns
    if (p > 0.5) reasons.unshift(`Text resembles known phishing emails (model confidence ${(p * 100).toFixed(0)}%)`);
  }

  // any VirusTotal detection sets a floor, regardless of ML/trust dampening
  if (vtMax >= 5) score = Math.max(score, DANGER);
  else if (vtMax >= 3) score = Math.max(score, WARN + 15);
  else if (vtMax >= 1) score = Math.max(score, WARN);

  score = Math.max(0, Math.min(score, 100));
  const level = score >= DANGER ? "danger" : score >= WARN ? "warn" : "safe";
  return {
    score: Math.round(score), level, reasons, notes, vtLines,
    detail: `ML ${p === null ? "n/a" : (p * 100).toFixed(0) + "%"} · rule points ${Math.round(rules.points)}${vt ? " · VirusTotal checked" : ""}`,
  };
}
