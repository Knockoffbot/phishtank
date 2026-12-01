// Gmail's class names are obfuscated and can change. If extraction breaks, inspect
// the DOM and update these selectors (they are all in this one object on purpose).
const SEL = {
  body: "div.a3s.aiL",          // message body container
  sender: "span.gD",            // has attributes: email, name
  subject: "h2.hP",
  attachment: "span.aV3",       // attachment filename chips
};

function extractEmail(bodyEl) {
  const thread = bodyEl.closest("div.adn") || document;
  const senderEl = thread.querySelector(SEL.sender);
  const links = [...bodyEl.querySelectorAll("a[href]")].map(a => ({
    text: (a.innerText || "").trim(),
    href: unwrapLink(a.href),   // unwrap Google / security-gateway redirects when readable
  }));
  return {
    senderName: senderEl?.getAttribute("name") || senderEl?.innerText || "",
    senderEmail: (senderEl?.getAttribute("email") || "").toLowerCase(),
    subject: document.querySelector(SEL.subject)?.innerText || "",
    body: bodyEl.innerText || "",
    links,
    attachments: [...thread.querySelectorAll(SEL.attachment)].map(e => e.innerText.trim()),
  };
}

const ICONS = {
  danger: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 2 1 21h22L12 2Zm1 15h-2v-2h2v2Zm0-4h-2V9h2v4Z"/></svg>',
  warn: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3Zm1 14h-2v-2h2v2Zm0-4h-2V7h2v5Z"/></svg>',
  safe: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3Zm-1.2 14.2-3.5-3.5 1.4-1.4 2.1 2.1 4.6-4.6 1.4 1.4-6 6Z"/></svg>',
};
const CHEVRON = '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M7.4 8.6 12 13.2l4.6-4.6L18 10l-6 6-6-6z"/></svg>';
const COPY = {
  danger: ["Likely phishing", "Don't click links or open attachments."],
  warn: ["Suspicious email", "Check the sender before you act on this."],
  safe: ["No major red flags", "Nothing suspicious was found."],
};

function h(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

// Turn one VirusTotal line from analyzer.js into a status chip + host.
function vtRow(line) {
  const m = line.match(/^([a-z0-9.-]+\.[a-z]{2,}): (.*)$/i);
  if (!m) return h("div", "pg-plain", line);
  const [, host, rest] = m;
  let kind = "unk", label = "Unknown";
  const c = rest.match(/(\d+) malicious, (\d+) suspicious/);
  if (/\(clean\)/.test(rest)) { kind = "ok"; label = "Clean"; }
  else if (c && (+c[1] || +c[2])) { kind = "bad"; label = +c[1] ? `${c[1]} flagged` : `${c[2]} suspicious`; }
  else if (/could not be checked/.test(rest)) label = "Not checked";
  else if (/not in VirusTotal/.test(rest)) label = "Not in database";
  const row = h("div", "pg-row");
  row.append(h("span", "pg-host", host), h("span", `pg-chip ${kind}`, label), h("span", "pg-rest", rest));
  return row;
}

function showBanner(bodyEl, result) {
  const parent = bodyEl.parentElement;
  const old = parent.querySelector(".phish-banner");
  // keep the reader's open/closed choice when the banner re-renders after the VirusTotal check
  let open = old ? old.dataset.open === "1" : result.level !== "safe";
  let touched = old ? old.dataset.touched === "1" : false;
  if (old && !touched) open = result.level !== "safe";
  old?.remove();

  const pending = /checking links/.test(result.detail || "");
  const [title, sub] = COPY[result.level];
  const root = h("section", `phish-banner phish-${result.level}`);
  root.setAttribute("role", "status");
  root.dataset.open = open ? "1" : "0";
  root.dataset.touched = touched ? "1" : "0";

  // header
  const head = h("div", "pg-head");
  const icon = h("div", "pg-icon"); icon.innerHTML = ICONS[result.level]; icon.setAttribute("aria-hidden", "true");
  const titles = h("div", "pg-titles");
  titles.append(h("p", "pg-title", title));
  const subEl = h("p", "pg-sub");
  if (pending) subEl.append(h("span", "pg-spin"), document.createTextNode("Checking links with VirusTotal…"));
  else subEl.textContent = sub;
  titles.append(subEl);
  const score = h("div", "pg-score");
  score.append(h("b", null, String(result.score)), h("span", null, "risk of 100"));
  head.append(icon, titles, score);
  root.append(head);

  // meter with threshold ticks (warn at 50, danger at 75, same as WARN/DANGER in analyzer.js)
  const meter = h("div", "pg-meter");
  meter.setAttribute("role", "meter");
  meter.setAttribute("aria-valuemin", "0"); meter.setAttribute("aria-valuemax", "100");
  meter.setAttribute("aria-valuenow", String(result.score));
  const fill = h("div", "pg-fill"); fill.style.width = "0%";
  meter.append(fill);
  for (const p of [50, 75]) { const t = h("i", "pg-tick"); t.style.left = p + "%"; meter.append(t); }
  root.append(meter);
  const scale = h("div", "pg-scale");
  [["Low", 0], ["Suspicious", 50], ["Danger", 75]].forEach(([t, p], i) => {
    const s = h("span", null, t); if (i) s.style.left = p + "%"; scale.append(s);
  });
  root.append(scale);
  requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = Math.max(result.score, 2) + "%"; }));

  // details
  const hasDetails = result.reasons.length || (result.notes || []).length || (result.vtLines || []).length || result.vtSummary;
  const body = h("div", "pg-body"); body.id = "pg-" + Math.random().toString(36).slice(2, 8);
  body.hidden = !open;
  if (result.reasons.length) {
    const s = h("div"); s.append(h("p", "pg-h", result.level === "safe" ? "Worth knowing" : "Why this was flagged"));
    const ul = h("ul", "pg-list"); result.reasons.forEach(r => ul.append(h("li", null, r))); s.append(ul); body.append(s);
  }
  if ((result.notes || []).length) {
    const s = h("div"); s.append(h("p", "pg-h", "Trust checks"));
    const ul = h("ul", "pg-list pg-good"); result.notes.forEach(n => ul.append(h("li", null, n))); s.append(ul); body.append(s);
  }
  if ((result.vtLines || []).length || result.vtSummary) {
    const s = h("div"); s.append(h("p", "pg-h", "VirusTotal link check"));
    const box = h("div", "pg-vt"); (result.vtLines || []).forEach(l => box.append(vtRow(l))); s.append(box);
    if (result.vtSummary) s.append(h("p", "pg-foot", result.vtSummary));
    body.append(s);
  }
  if (result.detail) body.append(h("p", "pg-foot", result.detail));

  if (hasDetails || result.detail) {
    const btn = h("button", "pg-toggle");
    btn.type = "button";
    btn.setAttribute("aria-expanded", String(open));
    btn.setAttribute("aria-controls", body.id);
    const label = h("span", null, open ? "Hide details" : "Show details");
    btn.append(label); btn.insertAdjacentHTML("beforeend", CHEVRON);
    btn.addEventListener("click", () => {
      const now = body.hidden; // hidden -> will open
      body.hidden = !now;
      btn.setAttribute("aria-expanded", String(now));
      label.textContent = now ? "Hide details" : "Show details";
      root.dataset.open = now ? "1" : "0"; root.dataset.touched = "1";
    });
    root.append(btn, body);
  }
  parent.insertBefore(root, bodyEl);
}

const VT_MAX_LINKS = 2;   // free VirusTotal tier is 4 requests/min; keep this small

function vtCandidates(email) {
  const seen = new Set(), eligible = [];
  let skipped = 0;
  for (const l of email.links) {
    let u; try { u = new URL(l.href); } catch { continue; }
    if (!/^https?:$/.test(u.protocol)) continue;
    const root = rootDomain(u.hostname);
    if (seen.has(u.hostname)) continue;
    seen.add(u.hostname);
    if (isGatewayHost(u.hostname) || TRUSTED_DOMAINS.has(root)) { skipped++; continue; }   // trusted or undecoded wrapper
    u.hash = "";
    eligible.push({ url: u.href, risk: checkUrl(u.href).score });
  }
  eligible.sort((a, b) => b.risk - a.risk);
  const urls = eligible.slice(0, VT_MAX_LINKS).map(x => x.url);
  return { urls, skipped, notChecked: eligible.length - urls.length };
}

function vtSummary({ urls, skipped, notChecked }) {
  const parts = [`${urls.length} link${urls.length === 1 ? "" : "s"} checked`];
  if (notChecked) parts.push(`${notChecked} not checked (limit of ${VT_MAX_LINKS} per email)`);
  if (skipped) parts.push(`${skipped} skipped (trusted domain or security-gateway wrapper)`);
  return parts.join(", ");
}

async function vtLookup(urls) {
  try {
    const resp = await chrome.runtime.sendMessage({ type: "vt", urls });
    return resp || { error: "failed" };
  } catch { return { error: "failed" }; }
}

const done = new WeakSet();
async function scan() {
  for (const bodyEl of document.querySelectorAll(SEL.body)) {
    if (done.has(bodyEl) || !bodyEl.innerText.trim()) continue;
    done.add(bodyEl);
    // One malformed email must not abort the scan for every other message on
    // screen (that is what happened when the model lookup threw).
    try {
    const email = extractEmail(bodyEl);
    const cand = vtCandidates(email);
    const first = await analyzeEmail(email, null, { vtPending: cand.urls.length > 0 });
    if (cand.urls.length) first.detail += " · checking links with VirusTotal…";
    else if (cand.skipped) first.vtSummary = "No external links to check: " + vtSummary(cand);
    showBanner(bodyEl, first);
    if (!cand.urls.length) continue;

    const resp = await vtLookup(cand.urls);
    if (resp.results) {
      const res = await analyzeEmail(email, resp.results);
      res.vtSummary = vtSummary(cand);
      showBanner(bodyEl, res);
    } else {
      const fallback = await analyzeEmail(email);   // lookup unavailable: no provisional trust
      fallback.vtLines = [resp.error === "no_key" ? "Not set up: add your VirusTotal API key in the extension options to enable this."
        : resp.error === "bad_key" ? "Your VirusTotal API key was rejected. Check it in the extension options."
        : "Lookup failed. Try again in a minute."];
      showBanner(bodyEl, fallback);
    }
    } catch (e) {
      console.warn("[phish] could not analyse this message", e);
    }
  }
}

let timer;
new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(scan, 400); })
  .observe(document.body, { childList: true, subtree: true });
scan();
