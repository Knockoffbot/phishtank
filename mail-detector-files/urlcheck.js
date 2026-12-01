// Plug your existing rule-based URL detector in here.
// Contract: checkUrl(urlString) -> { score: 0..100, reasons: [string] }
// Replace the body with your real rules (or paste your detector above and call it).

function checkUrl(urlString) {
  const reasons = [];
  let score = 0;
  let u;
  try { u = new URL(urlString); } catch { return { score: 0, reasons }; }

  // --- placeholder rules, replace with yours ---
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname)) { score += 50; reasons.push("IP address used as host"); }
  if (u.hostname.split(".").length > 4) { score += 20; reasons.push("Excessive subdomains"); }
  if (u.hostname.includes("xn--")) { score += 30; reasons.push("Punycode (possible lookalike) domain"); }
  if (u.protocol !== "https:") { score += 15; reasons.push("Not HTTPS"); }
  if (/(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly)$/i.test(u.hostname)) { score += 20; reasons.push("URL shortener"); }

  return { score: Math.min(score, 100), reasons };
}
