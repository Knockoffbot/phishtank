const $ = id => document.getElementById(id);
const btn = $("check");
let currentUrl = "";

const ICONS = {
  safe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5L15.5 10"/></svg>',
  warn: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.01"/></svg>',
  danger: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8.5 8.5l7 7M15.5 8.5l-7 7"/></svg>',
};
const COPY = {
  safe:   { title: "No major red flags", sub: "That doesn't guarantee a site is safe. Take care with logins and payments." },
  warn:   { title: "Suspicious link",    sub: "Don't enter passwords or payment details unless you trust this site." },
  danger: { title: "Likely phishing",    sub: "Leave this page and don't enter any information." },
};

$("opts").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("opts").addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") chrome.runtime.openOptionsPage(); });

function showSite(url) {
  const el = $("site");
  el.textContent = "";
  try {
    const u = new URL(url);
    const host = document.createElement("div");
    host.className = "host";
    host.textContent = u.host;
    el.appendChild(host);
    const rest = (u.pathname + u.search + u.hash).replace(/^\/$/, "");
    if (rest || u.protocol !== "https:") {
      const r = document.createElement("div");
      r.className = "rest";
      r.textContent = u.protocol + "//" + (rest ? "…" + rest.slice(0, 80) + (rest.length > 80 ? "…" : "") : "");
      el.appendChild(r);
    }
  } catch { el.textContent = url; }
}

function setVt(text) { $("vt").textContent = "VirusTotal: " + text; }

function render(result) {
  const v = $("verdict");
  v.dataset.level = result.level;
  $("icon").innerHTML = ICONS[result.level];
  $("title").textContent = COPY[result.level].title;
  $("sub").textContent = COPY[result.level].sub;

  // meter zones follow the real thresholds from analyzer.js
  const [z1, z2, z3] = $("meter").querySelectorAll("i");
  z1.style.width = WARN + "%";
  z2.style.width = (DANGER - WARN) + "%";
  z3.style.width = (100 - DANGER) + "%";
  $("pin").style.left = Math.min(Math.max(result.score, 1), 99) + "%";
  $("scoreLabel").textContent = "Risk " + result.score + " / 100";

  const ul = $("reasons");
  ul.textContent = "";
  result.reasons.forEach(r => { const li = document.createElement("li"); li.textContent = r; ul.appendChild(li); });
  $("none").hidden = result.reasons.length > 0;
  $("detail").textContent = result.detail;

  $("loading").hidden = true;
  v.hidden = false;
}

async function run() {
  btn.disabled = true;
  btn.textContent = "Checking…";
  $("verdict").hidden = true;
  $("loading").hidden = false;
  setVt("checking…");

  render(await analyzeUrl(currentUrl));

  const vt = await chrome.runtime.sendMessage({ type: "vt", url: currentUrl }).catch(() => null);
  if (vt && !vt.error) {
    render(await analyzeUrl(currentUrl, vt));
    setVt(vt.stats === null ? "no record yet" : "checked");
  } else if (!vt || vt.error === "no_key") {
    setVt("off");
  } else if (vt.error === "bad_key") {
    setVt("key rejected, check Settings");
  } else if (vt.error === "rate_limited") {
    setVt("limit reached, try later");
  } else {
    setVt("lookup failed");
  }

  btn.textContent = "Check again";
  btn.disabled = false;
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentUrl = tab?.url || "";
  if (!/^https?:\/\//i.test(currentUrl)) {
    $("site").textContent = "This page can't be checked. Only http and https pages are supported.";
    btn.disabled = true;
    setVt("off");
    return;
  }
  showSite(currentUrl);
  btn.addEventListener("click", run);
  run(); // check automatically when the popup opens
}

init();
