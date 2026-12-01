const keyEl = document.getElementById("key");
const msg = document.getElementById("msg");
function say(t) { msg.textContent = t; setTimeout(() => (msg.textContent = ""), 2500); }

chrome.storage.local.get("vtKey").then(({ vtKey }) => { if (vtKey) keyEl.value = vtKey; });

document.getElementById("save").addEventListener("click", async () => {
  await chrome.storage.local.set({ vtKey: keyEl.value.trim() });
  say(keyEl.value.trim() ? "Saved" : "Key removed");
});
document.getElementById("clear").addEventListener("click", async () => {
  keyEl.value = "";
  await chrome.storage.local.remove("vtKey");
  say("Key removed");
});
document.getElementById("toggle").addEventListener("click", e => {
  const show = keyEl.type === "password";
  keyEl.type = show ? "text" : "password";
  e.target.textContent = show ? "Hide" : "Show";
});
