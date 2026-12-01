const keyEl = document.getElementById("key");
const msg = document.getElementById("msg");
const state = document.getElementById("state");

function say(text, kind = "") { msg.textContent = text; msg.className = kind; }
function setState(on) { state.textContent = on ? "On" : "Off"; state.classList.toggle("on", on); }

chrome.storage.local.get("vtKey").then(({ vtKey }) => { if (vtKey) keyEl.value = vtKey; setState(!!vtKey); });

document.getElementById("show").addEventListener("click", e => {
  const hidden = keyEl.type === "password";
  keyEl.type = hidden ? "text" : "password";
  e.target.textContent = hidden ? "Hide" : "Show";
  e.target.setAttribute("aria-pressed", String(hidden));
});

document.getElementById("save").addEventListener("click", async () => {
  const v = keyEl.value.trim();
  await chrome.storage.local.set({ vtKey: v });
  setState(!!v);
  say(v ? "Key saved. Reload open Gmail tabs to use it." : "Key is empty, so link checking is off.", v ? "ok" : "");
});

document.getElementById("clear").addEventListener("click", async () => {
  await chrome.storage.local.remove("vtKey");
  keyEl.value = "";
  setState(false);
  say("Key removed. Link checking is off.");
});

document.getElementById("test").addEventListener("click", async e => {
  const v = keyEl.value.trim();
  if (!v) return say("Paste a key first.", "bad");
  e.target.disabled = true; say("Testing…");
  try {
    // lookup of a harmless known URL; 200 or 404 both mean the key was accepted
    const id = btoa("http://example.com/").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const res = await fetch("https://www.virustotal.com/api/v3/urls/" + id, { headers: { "x-apikey": v } });
    if (res.status === 200 || res.status === 404) say("Key works.", "ok");
    else if (res.status === 401 || res.status === 403) say("VirusTotal rejected this key. Check that you copied all of it.", "bad");
    else if (res.status === 429) say("Rate limit reached. The key is probably fine; try again in a minute.", "bad");
    else say("VirusTotal returned an error (" + res.status + "). Try again later.", "bad");
  } catch { say("Could not reach VirusTotal. Check your connection.", "bad"); }
  e.target.disabled = false;
});
