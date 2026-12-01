/*
Score every email in mail_eval.jsonl with the REAL urlcheck.js + analyzer.js
from the mail-detector-files folder (read-only; nothing is modified).

    node mail_probe.js

Prints the model's raw P(phishing) distribution per class and the final
safe/warn/danger verdicts, so we can see WHERE the spam escapes:
the model, the rule layer, or the 60/40 blend.
*/
const fs = require("fs");
const path = require("path");
const Module = require("module");

const SRC_DIR = process.argv[2] || "C:\\Users\\Tanish\\OneDrive\\Desktop\\minor proj\\PhishGuard\\mail-detector-files";
const EVAL = process.argv[3] || path.join(__dirname, "mail_eval.jsonl");

const modelData = JSON.parse(fs.readFileSync(path.join(SRC_DIR, "model.json"), "utf8"));
const USE_PROXY = process.argv.includes("--safe-lookup");
// analyzer.js does MODEL.terms[t] on a plain object, so a token like "constructor"
// or "__proto__" resolves to an inherited Object.prototype member instead of a
// missing n-gram and blows up destructuring. The proxy below emulates a Map
// lookup so we can also measure what the model *would* say.
const safeTerms = new Proxy(modelData.terms, {
  get(t, k) { return Object.prototype.hasOwnProperty.call(t, k) ? t[k] : undefined; },
});
const servedModel = USE_PROXY ? { ...modelData, terms: safeTerms } : modelData;
global.chrome = { runtime: { getURL: p => "file:///" + p } };
global.fetch = async u => {
  const name = String(u).split("/").pop();
  if (name === "model.json") return { ok: true, json: async () => servedModel };
  return { ok: false, status: 404, json: async () => ({}) };
};

const src =
  fs.readFileSync(path.join(SRC_DIR, "urlcheck.js"), "utf8") + "\n" +
  fs.readFileSync(path.join(SRC_DIR, "analyzer.js"), "utf8") + "\n" +
  "module.exports = { analyzeEmail, mlScore, ruleSignals, tokenize };";
const mod = new Module(path.join(__dirname, "mailbundle.js"), null);
mod.filename = path.join(__dirname, "mailbundle.js");
mod.paths = Module._nodeModulePaths(__dirname);
mod._compile(src, mod.filename);
const { analyzeEmail, mlScore, ruleSignals } = mod.exports;

function toEmail(row) {
  const links = row.urls.map(u => ({ text: u, href: u }));
  // crude: first line is the subject in our dataset ("Subject. body" was collapsed)
  const text = row.text;
  const cut = text.indexOf(". ");
  const subject = cut > 0 && cut < 200 ? text.slice(0, cut) : text.slice(0, 80);
  const body = cut > 0 ? text.slice(cut + 2) : text;
  return {
    senderName: "", senderEmail: "unknown@example.com",
    subject, body, links, attachments: [],
  };
}

function pct(x) { return (x * 100).toFixed(1) + "%"; }
function quantiles(arr) {
  const a = [...arr].sort((x, y) => x - y);
  const q = p => a.length ? a[Math.min(a.length - 1, Math.floor(p * a.length))] : NaN;
  return { p10: q(0.1), p25: q(0.25), p50: q(0.5), p75: q(0.75), p90: q(0.9) };
}

(async () => {
  await analyzeEmail(toEmail({ text: "warm up the model", label: 0, urls: [] })); // triggers loadModel()
  const rows = fs.readFileSync(EVAL, "utf8").trim().split("\n").map(l => JSON.parse(l));

  const ps = { 0: [], 1: [] };
  const verdict = { 0: { safe: 0, warn: 0, danger: 0 }, 1: { safe: 0, warn: 0, danger: 0 } };
  const misses = [];
  const falseAlarms = [];
  const rulePts = { 0: [], 1: [] };
  const errors = { 0: 0, 1: 0 };
  const errorSamples = [];
  const pairs = [];

  for (const row of rows) {
    const email = toEmail(row);
    let p = null, rules = { points: 0, reasons: [] }, res;
    try {
      p = mlScore(email.subject + "\n" + email.body);
      rules = ruleSignals(email);
      res = await analyzeEmail(email);
    } catch (e) {
      errors[row.label]++;
      if (errorSamples.length < 3) errorSamples.push({ row, msg: String(e && e.message) });
      continue;
    }
    ps[row.label].push(p === null ? 0.5 : p);
    rulePts[row.label].push(rules.points);
    pairs.push({ y: row.label, p: p === null ? 0.5 : p, r: Math.min(rules.points, 100) });
    verdict[row.label][res.level]++;
    if (row.label === 1 && res.level === "safe") misses.push({ row, p, rules, res });
    if (row.label === 0 && res.level !== "safe") falseAlarms.push({ row, p, rules, res });
  }

  if (errors[0] + errors[1]) {
    console.log(`\n!! analyzeEmail THREW on ${errors[0] + errors[1]} emails ` +
      `(legit ${errors[0]}, phish ${errors[1]}) - in content.js that aborts the whole scan()`);
    for (const e of errorSamples) console.log(`   ${e.msg} :: ${e.row.text.slice(0, 90).replace(/\s+/g, " ")}`);
  }

  console.log(`\nemails: ${rows.length}  (legit ${ps[0].length}, phish ${ps[1].length})`);
  for (const lab of [0, 1]) {
    const name = lab === 1 ? "PHISH" : "LEGIT";
    const q = quantiles(ps[lab]);
    console.log(`\n${name}: model P(phishing)  median ${(q.p50 * 100).toFixed(1)}%  ` +
      `p10 ${(q.p10 * 100).toFixed(1)}%  p25 ${(q.p25 * 100).toFixed(1)}%  ` +
      `p75 ${(q.p75 * 100).toFixed(1)}%  p90 ${(q.p90 * 100).toFixed(1)}%`);
    const v = verdict[lab];
    const n = ps[lab].length;
    console.log(`${name}: verdict  safe ${pct(v.safe / n)} (${v.safe})  warn ${pct(v.warn / n)} (${v.warn})  ` +
      `danger ${pct(v.danger / n)} (${v.danger})`);
    const rq = quantiles(rulePts[lab]);
    console.log(`${name}: rule points median ${rq.p50}  p75 ${rq.p75}  p90 ${rq.p90}`);
  }
  const ph = verdict[1], lg = verdict[0];
  console.log(`\nPHISH caught (warn+danger): ${pct((ph.warn + ph.danger) / ps[1].length)}`);
  console.log(`LEGIT false alarms        : ${pct((lg.warn + lg.danger) / ps[0].length)}`);

  console.log("\n--- 5 sample MISSED phish (scored safe) ---");
  for (const m of misses.slice(0, 5)) {
    console.log(`  score ${m.res.score} p=${(m.p * 100).toFixed(1)}% rules=${m.rules.points}`);
    console.log(`    ${m.row.text.slice(0, 160).replace(/\s+/g, " ")}`);
  }
  console.log("\n--- 5 sample FALSE ALARMS (legit scored warn/danger) ---");
  for (const f of falseAlarms.slice(0, 5)) {
    console.log(`  score ${f.res.score} p=${(f.p * 100).toFixed(1)}% rules=${f.rules.points} ` +
      `[${f.res.reasons.slice(0, 3).join(" | ")}]`);
    console.log(`    ${f.row.text.slice(0, 160).replace(/\s+/g, " ")}`);
  }

  // ---- operating-point sweep (risk = 100*clamp((q-Q_LO)/(Q_HI-Q_LO)) then noisy-OR with rules) ----
  const nl = pairs.filter(x => x.y === 0).length, np = pairs.filter(x => x.y === 1).length;
  console.log(`\n--- operating point sweep (legit ${nl}, phish ${np}) ---`);
  console.log(`${"Q_LO-Q_HI".padEnd(14)} ${"FP@warn".padStart(9)} ${"danger FP".padStart(10)} ${"TPR@warn".padStart(10)} ${"TPR@danger".padStart(11)}`);
  for (const lo of [0.55, 0.60, 0.65, 0.70, 0.75]) {
    for (const hi of [0.95, 0.98]) {
      let fw = 0, fd = 0, tw = 0, td = 0;
      for (const x of pairs) {
        const t = Math.max(0, Math.min(1, (x.p - lo) / (hi - lo)));
        const s = 100 * (1 - (1 - t) * (1 - x.r / 100));
        if (x.y === 0) { if (s >= 50) fw++; if (s >= 75) fd++; }
        else { if (s >= 50) tw++; if (s >= 75) td++; }
      }
      console.log(`${(lo + "-" + hi).padEnd(14)} ${(fw / nl * 100).toFixed(2).padStart(8)}% ${(fd / nl * 100).toFixed(2).padStart(9)}% ` +
        `${(tw / np * 100).toFixed(1).padStart(9)}% ${(td / np * 100).toFixed(1).padStart(10)}%`);
    }
  }
})();
