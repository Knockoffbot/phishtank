const CACHE_TTL_FOUND = 24 * 3600e3;
const CACHE_TTL_MISSING = 3600e3;

function urlId(url) {
  const bytes = new TextEncoder().encode(url);
  let bin = "";
  bytes.forEach(b => (bin += String.fromCharCode(b)));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function lookup(url, apiKey) {
  const id = urlId(url);
  const ck = "vt:" + id;
  const cached = (await chrome.storage.local.get(ck))[ck];
  if (cached && Date.now() - cached.t < (cached.stats ? CACHE_TTL_FOUND : CACHE_TTL_MISSING)) return { stats: cached.stats };

  const res = await fetch("https://www.virustotal.com/api/v3/urls/" + id, { headers: { "x-apikey": apiKey } });
  if (res.status === 404) { await chrome.storage.local.set({ [ck]: { t: Date.now(), stats: null } }); return { stats: null }; }
  if (res.status === 401 || res.status === 403) return { error: "bad_key" };
  if (res.status === 429) return { error: "rate_limited" };
  if (!res.ok) return { error: "http_" + res.status };
  const stats = (await res.json()).data.attributes.last_analysis_stats;
  await chrome.storage.local.set({ [ck]: { t: Date.now(), stats } });
  return { stats };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== "vt") return;
  (async () => {
    const { vtKey } = await chrome.storage.local.get("vtKey");
    if (!vtKey) return sendResponse({ error: "no_key" });
    sendResponse(await lookup(msg.url, vtKey));
  })();
  return true;
});
