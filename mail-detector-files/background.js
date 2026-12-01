// Service worker: VirusTotal URL lookups (lookup-only, never submits URLs for scanning).
const VT_SPACING_MS = 15500;          // free tier: 4 requests/min
const CACHE_TTL_FOUND = 24 * 3600e3;
const CACHE_TTL_MISSING = 3600e3;

const sleep = ms => new Promise(r => setTimeout(r, ms));
let chain = Promise.resolve();
let lastCall = 0;
function throttled(fn) {
  const run = chain.then(async () => {
    const wait = Math.max(0, lastCall + VT_SPACING_MS - Date.now());
    if (wait) await sleep(wait);
    lastCall = Date.now();
    return fn();
  });
  chain = run.catch(() => {});
  return run;
}

function urlId(url) {   // VirusTotal URL identifier: unpadded base64url of the URL
  const bytes = new TextEncoder().encode(url);
  let bin = "";
  bytes.forEach(b => (bin += String.fromCharCode(b)));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function lookup(url, apiKey) {
  const id = urlId(url);
  const ck = "vt:" + id;
  const cached = (await chrome.storage.local.get(ck))[ck];
  if (cached && Date.now() - cached.t < (cached.stats ? CACHE_TTL_FOUND : CACHE_TTL_MISSING)) return cached.stats || null;

  const res = await throttled(() =>
    fetch("https://www.virustotal.com/api/v3/urls/" + id, { headers: { "x-apikey": apiKey } })
  );
  if (res.status === 404) { await chrome.storage.local.set({ [ck]: { t: Date.now(), stats: null } }); return null; }
  if (res.status === 401 || res.status === 403) throw new Error("bad_key");
  if (res.status === 429) throw new Error("rate_limited");
  if (!res.ok) throw new Error("http_" + res.status);
  const stats = (await res.json()).data.attributes.last_analysis_stats;
  await chrome.storage.local.set({ [ck]: { t: Date.now(), stats } });
  return stats;
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== "vt") return;
  (async () => {
    const { vtKey } = await chrome.storage.local.get("vtKey");
    if (!vtKey) return sendResponse({ error: "no_key" });
    const results = {};
    for (const u of msg.urls) {
      try { results[u] = await lookup(u, vtKey); }
      catch (e) { if (e.message === "bad_key") return sendResponse({ error: "bad_key" }); results[u] = { error: e.message }; }
    }
    sendResponse({ results });
  })();
  return true;   // keep the channel open for the async response
});
