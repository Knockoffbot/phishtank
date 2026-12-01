// ---------- Rule-based URL detector ----------
// Contract: checkUrl(urlString, trustedSet) -> { score: 0..100, reasons: [string], trusted: bool }
//
// Design notes (why this no longer flags google.com / youtube.com):
//   * Every rule looks at the *registrable domain* (eTLD+1), never the raw
//     hostname, so "accounts.google.com" is judged as "google.com".
//   * Known-popular domains are checked against trusted.json and, when they
//     match, the rule engine returns 0 points. Reputation beats heuristics.
//   * Rules that punished normal sites (deep subdomains, any http, long URLs)
//     were dropped or tightened.
//   * No rule scores a plain https URL on a normal domain.

// Public-suffix-ish list: two-label suffixes where eTLD+1 is 3 labels.
// (A deliberately small subset - enough to get "example.co.uk" right.)
const MULTI_LABEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "net.uk", "sch.uk", "ltd.uk", "plc.uk",
  "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "edu.in", "gov.in", "res.in", "nic.in",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp",
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
  "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
  "co.za", "org.za", "net.za", "gov.za", "ac.za",
  "com.br", "net.br", "org.br", "gov.br", "edu.br",
  "com.mx", "com.ar", "com.co", "com.pe", "com.ve", "com.ec", "com.uy", "com.py", "com.bo",
  "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
  "com.my", "com.ph", "com.vn", "com.pk", "com.bd", "com.np", "com.lk", "com.mm", "com.kh",
  "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id", "biz.id",
  "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
  "co.th", "in.th", "or.th", "ac.th", "go.th",
  "com.tw", "com.hk", "com.mo", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
  "com.sa", "com.eg", "com.tr", "com.ua", "com.ru", "com.pl", "com.es", "com.pt",
  "com.gr", "com.cy", "com.mt", "com.hr", "com.ro", "com.bg", "com.al", "com.mk",
  "co.il", "org.il", "ac.il", "gov.il",
  "co.ke", "co.tz", "co.ug", "co.zw", "com.ng", "com.gh", "com.et",
]);

// Private suffixes: the real owner is one label further right, so trusting
// "amazonaws.com" or "github.io" would trust every attacker subdomain.
const PRIVATE_SUFFIXES = new Set([
  "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "wixsite.com", "weebly.com",
  "netlify.app", "vercel.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
  "appspot.com", "azurewebsites.net", "cloudfront.net", "herokuapp.com", "onrender.com",
  "fly.dev", "deno.dev", "glitch.me", "repl.co", "surge.sh", "now.sh", "koyeb.app",
  "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org", "sytes.net",
  "3utilities.com", "bounceme.net", "myftp.org", "servebeer.com", "redirectme.net",
  "cprapid.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "loca.lt",
  "localtunnel.me", "pagekite.me", "telebit.io", "up.railway.app", "amplifyapp.com",
  "amazonaws.com", "elasticbeanstalk.com", "s3.amazonaws.com", "execute-api.amazonaws.com",
]);

// Brand tokens abused in lookalike domains. Checked as whole labels only.
const BRANDS = [
  "google", "youtube", "gmail", "facebook", "instagram", "whatsapp", "messenger",
  "amazon", "apple", "microsoft", "netflix", "paypal", "linkedin", "twitter",
  "dropbox", "adobe", "outlook", "office365", "icloud", "binance", "coinbase",
  "paytm", "phonepe", "flipkart", "myntra", "irctc", "snapchat", "telegram",
  "discord", "steam", "spotify", "github", "hdfc", "icici", "axisbank", "sbi",
  "onlinesbi", "kotak", "yesbank", "americanexpress",
];

// TLDs with a very high phishing ratio (free / cheap / frequently abused).
// Kept short and deliberately excludes .info/.online/.site/.shop/.live,
// which have plenty of legitimate use.
const RISKY_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "top", "click", "zip", "mov", "cam", "buzz", "monster",
  "sbs", "cfd", "icu", "lol", "quest", "cyou", "rest", "bar", "work", "loan", "download",
]);

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
  "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "lnkd.in", "tiny.cc", "bitly.com",
  "shorte.st", "adf.ly", "bl.ink", "p1.im", "soo.gd", "clck.ru", "v.gd",
]);

function registrableDomain(host) {
  const h = host.toLowerCase().replace(/\.$/, "");
  const labels = h.split(".");
  if (labels.length <= 2) return h;
  if (labels.length >= 3) {
    const lastThree = labels.slice(-3).join(".");
    if (PRIVATE_SUFFIXES.has(lastThree)) return labels.slice(-4).join(".");
  }
  const lastTwo = labels.slice(-2).join(".");
  if (PRIVATE_SUFFIXES.has(lastTwo) || MULTI_LABEL_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join(".");
  }
  return lastTwo;
}

function looksLikeIp(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (/^\[[0-9a-f:]+\]$/i.test(host)) return true; // IPv6 literal
  return false;
}

// Digit-for-letter substitutions used to fake a brand (paypa1, micr0soft, amaz0n).
const LEET = { 0: "o", 1: "l", 3: "e", 4: "a", 5: "s", 7: "t", 8: "b", 9: "g" };
function deLeet(s) { return s.replace(/[01345789]/g, c => LEET[c]); }

function brandAbuse(host, reg) {
  const hostLabels = host.toLowerCase().split(".");
  const regLabels = reg.split(".");
  const subLabels = hostLabels.slice(0, Math.max(0, hostLabels.length - regLabels.length));

  for (const label of subLabels) {
    if (BRANDS.includes(label)) return `brand name "${label}" used as a subdomain`;
  }
  for (const label of regLabels) {
    if (BRANDS.includes(label)) continue; // the real deal (trusted check handles it)
    for (const b of BRANDS) {
      if (label === b) return `official brand name "${b}" on a non-official domain`;
      if (label.startsWith(b + "-") || label.endsWith("-" + b)) {
        return `brand name "${b}" combined with other words`;
      }
    }
    const de = deLeet(label);
    for (const b of BRANDS) {
      if (de.includes(b) && !label.includes(b)) {
        return `brand name "${b}" written with digit substitutions (${label})`;
      }
    }
  }
  return null;
}

function checkUrl(urlString, trustedSet) {
  const reasons = [];
  let score = 0;
  let u;
  try { u = new URL(urlString); } catch { return { score: 0, reasons, trusted: false }; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return { score: 0, reasons, trusted: false };

  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const reg = registrableDomain(host);
  const trusted = !!(trustedSet && (trustedSet.has(reg) || trustedSet.has(host)));

  if (trusted) {
    // Known-popular domain: reputation wins; only report genuinely odd bits.
    if (u.protocol !== "https:") reasons.push("Known site, but served over plain HTTP");
    return { score: 0, reasons, trusted: true, host, reg };
  }

  if (looksLikeIp(host)) { score += 55; reasons.push("IP address used instead of a domain name"); }
  if (host.includes("xn--")) { score += 50; reasons.push("Punycode host (possible lookalike domain)"); }
  if (u.username || u.password) { score += 50; reasons.push("'@' credentials in URL (classic redirect trick)"); }
  if (SHORTENERS.has(reg)) { score += 20; reasons.push("Link shortener hides the real destination"); }

  const tld = reg.split(".").pop();
  if (RISKY_TLDS.has(tld)) { score += 15; reasons.push(`Frequently abused top-level domain ".${tld}"`); }

  const abuse = brandAbuse(host, reg);
  if (abuse) { score += 35; reasons.push(`Impersonation: ${abuse}`); }

  const labelCount = host.split(".").length - reg.split(".").length;
  if (labelCount >= 3) { score += 15; reasons.push("Unusually deep subdomain chain"); }

  const hyphens = (reg.match(/-/g) || []).length;
  if (hyphens >= 3) { score += 12; reasons.push("Many hyphens in the domain name"); }

  if (u.protocol !== "https:") { score += 12; reasons.push("Not HTTPS (traffic is not encrypted)"); }
  if (u.port && u.port !== "80" && u.port !== "443") { score += 10; reasons.push(`Non-standard port ${u.port}`); }
  if (/%[0-9a-f]{2}/i.test(host)) { score += 15; reasons.push("Percent-encoded characters in the host"); }
  if (host.length > 40) { score += 8; reasons.push("Unusually long hostname"); }

  return { score: Math.min(score, 100), reasons, trusted: false, host, reg };
}

if (typeof module !== "undefined") {
  module.exports = { checkUrl, registrableDomain, brandAbuse, SHORTENERS };
}
