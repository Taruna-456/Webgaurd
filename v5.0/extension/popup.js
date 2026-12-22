const API_BASE = "http://127.0.0.1:8765";

document.addEventListener("DOMContentLoaded", async () => {
  document.getElementById("scanButton").addEventListener("click", scanCurrentWebsite);
  document.getElementById("downloadReport").addEventListener("click", downloadReport);
  document.getElementById("clearHistory").addEventListener("click", clearHistory);
  await renderHistory();
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  if (tab) {
    setText("pageTitle", tab.title || "Current page");
    setText("pageUrl", tab.url || "");
    // Re-show the last scan if it was for this same page (popup closes when it loses focus).
    const stored = await chrome.storage.local.get({webguardLast: null});
    if (stored.webguardLast && stored.webguardLast.page.url === tab.url) {
      latestReport = stored.webguardLast;
      renderReport(latestReport);
      document.getElementById("downloadReport").disabled = false;
      setText("scanMessage", "Showing the last scan of this page. Scan again to refresh.");
    }
  }
});

let latestReport = null;
function setText(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = String(value);
}

async function scanCurrentWebsite() {
  const button = document.getElementById("scanButton");
  const message = document.getElementById("scanMessage");
  button.disabled = true;
  button.textContent = "Scanning…";
  message.textContent = "Inspecting page structure and resources…";
  try {
    const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
    if (!tab?.id || !/^https?:\/\//i.test(tab.url || "")) {
      throw new Error("Open a normal HTTP or HTTPS webpage before scanning.");
    }
    const injected = await chrome.scripting.executeScript({
      target: {tabId: tab.id},
      func: scanPageInTab
    });
    const pageData = injected?.[0]?.result;
    if (!pageData) throw new Error("The page did not return scan data.");

    let backendData = null;
    try {
      const response = await fetch(`${API_BASE}/analyze`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(pageData)
      });
      if (response.ok) backendData = await response.json();
      else message.textContent = "Page scan complete; backend returned an error.";
    } catch (_) {
      message.textContent = "Page scan complete; Python backend is offline. Showing local analysis.";
    }

    latestReport = buildReport(pageData, backendData);
    renderReport(latestReport);
    await saveHistory(latestReport);
    await renderHistory();
    document.getElementById("downloadReport").disabled = false;
    if (backendData) message.textContent = "Scan complete. Local analysis and backend assessment returned.";
    else message.textContent = "Scan complete using browser-side analysis only.";
  } catch (error) {
    message.textContent = `Scan failed: ${error.message}`;
  } finally {
    button.disabled = false;
    button.textContent = "Scan website";
  }
}

function scanPageInTab() {
  const findings = [];
  const resources = [];
  // Every finding carries an explicit score weight so the score is explainable.
  // Common JavaScript patterns (URI decoding, innerHTML, createElement) appear on most
  // modern sites, so they weigh less than transport or integrity problems.
  const WEIGHTS = {high: 20, medium: 8, low: 2};
  const JS_WEIGHTS = {high: 10, medium: 3, low: 1};
  const add = (severity, category, message, evidence = "", weight) => findings.push({
    severity, category, message, evidence: String(evidence).slice(0, 220),
    weight: weight ?? WEIGHTS[severity]
  });
  const rules = [
    ["Dynamic code execution", /\beval\s*\(/i, "high"],
    ["Function constructor", /\bnew\s+Function\s*\(/i, "high"],
    ["Document writing", /\bdocument\.write\s*\(/i, "medium"],
    ["HTML insertion sink", /\.innerHTML\s*=/i, "medium"],
    ["Dynamic script element creation", /createElement\s*\(\s*['"]script['"]\s*\)/i, "medium"],
    ["String passed to timer", /\b(?:setTimeout|setInterval)\s*\(\s*['"`]/i, "medium"],
    ["Base64 decoding", /\batob\s*\(/i, "low"],
    ["Character-code construction", /String\.fromCharCode\s*\(/i, "low"],
    ["URI decoding", /\bdecodeURIComponent\s*\(/i, "low"]
  ];
  const inspect = code => rules.filter(rule => rule[1].test(code)).map(rule => ({name: rule[0], severity: rule[2]}));
  let externalScripts = 0, inlineScripts = 0, crossOrigin = 0, sameOrigin = 0;
  let httpResources = 0, missingSRI = 0, hiddenFrames = 0, inlineHandlers = 0;
  const seenURLs = new Set();
  const patternHits = new Map(); // pattern name -> {severity, count}

  for (const script of Array.from(document.scripts)) {
    const src = script.src || "";
    const codeMatches = inspect(script.textContent || "");
    if (src) {
      externalScripts++;
      try {
        const u = new URL(src);
        if (u.origin === location.origin) sameOrigin++; else crossOrigin++;
        if (u.protocol === "http:") {
          httpResources++;
          add("high", "Transport security", "Script is loaded over insecure HTTP.", u.href);
        }
        if (u.origin !== location.origin && !script.integrity) {
          missingSRI++;
          add("low", "Resource integrity", "External script has no Subresource Integrity attribute.", u.href);
        }
        resources.push({type: "External script", url: u.href, indicators: codeMatches.map(x => x.name)});
        seenURLs.add(u.href);
      } catch (_) {
        add("low", "Resource analysis", "Could not parse script URL.", src);
      }
    } else {
      inlineScripts++;
      resources.push({type: "Inline script", url: "Embedded JavaScript", indicators: codeMatches.map(x => x.name)});
      for (const match of codeMatches) {
        const hit = patternHits.get(match.name) || {severity: match.severity, count: 0};
        hit.count++;
        patternHits.set(match.name, hit);
      }
    }
  }

  // One grouped finding per pattern (not one per script), so busy sites are not over-counted.
  for (const [name, hit] of patternHits) {
    add(hit.severity, "JavaScript analysis",
      `${name} pattern found in ${hit.count} of ${inlineScripts} inline script(s).`, name, JS_WEIGHTS[hit.severity]);
  }

  // Subresources only. Plain <a href> navigation links are not "loaded" resources,
  // so they are neither inventoried nor flagged as insecure HTTP resources.
  for (const el of document.querySelectorAll("[src], link[href], object[data], form[action]")) {
    const tag = el.tagName.toLowerCase();
    if (tag === "script") continue; // already handled above
    const raw = el.getAttribute("src") || el.getAttribute("href") || el.getAttribute("data") || el.getAttribute("action");
    if (!raw) continue;
    try {
      const u = new URL(raw, location.href);
      if (!/^https?:$/.test(u.protocol)) continue;
      if (seenURLs.has(u.href)) continue;
      seenURLs.add(u.href);
      if (u.protocol === "http:" && location.protocol === "https:") {
        httpResources++;
        add("medium", "Transport security", "Page resource is loaded over insecure HTTP (mixed content).", u.href);
      } else if (u.protocol === "http:" && u.hostname !== location.hostname) {
        httpResources++;
        add("medium", "Transport security", "Cross-site resource is loaded over insecure HTTP.", u.href);
      }
      resources.push({type: tag, url: u.href, indicators: []});
    } catch (_) {}
  }

  for (const frame of document.querySelectorAll("iframe")) {
    const style = getComputedStyle(frame);
    const rect = frame.getBoundingClientRect();
    // <=5px: a 0x0 or 1x1 iframe still measures ~4-5px wide because of the default 2px border.
    const hidden = frame.hidden || style.display === "none" || style.visibility === "hidden" ||
      style.opacity === "0" || rect.width <= 5 || rect.height <= 5;
    if (hidden) {
      hiddenFrames++;
      add("medium", "DOM analysis", "Hidden or zero-size iframe detected.", frame.src || "No source");
    }
  }

  for (const el of document.querySelectorAll("*")) {
    for (const attr of el.attributes) {
      if (/^on[a-z]+$/i.test(attr.name)) inlineHandlers++;
    }
  }
  if (inlineHandlers > 0) add("low", "DOM analysis", `${inlineHandlers} inline event handler attribute(s) found.`, "Inline handlers are not inherently malicious.");

  const host = location.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "[::1]";
  if (location.protocol === "http:" && !isLocal) {
    add("medium", "Transport security", "The page itself is served over insecure HTTP.", location.href);
  }
  const suspiciousURLFeatures = {
    usesIPAddress: /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host),
    hasPunycode: host.includes("xn--"),
    urlLength: location.href.length,
    hostnameLength: host.length,
    subdomainCount: /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ? 0 : Math.max(0, host.split(".").length - 2),
    usesHttps: location.protocol === "https:"
  };

  const monitorKey = "__webguard_v5_activity";
  if (!window[monitorKey]) {
    const log = [];
    const observer = new MutationObserver(records => {
      for (const record of records) for (const node of record.addedNodes) {
        if (node.nodeType !== 1) continue;
        const found = [];
        if (node.tagName === "SCRIPT") found.push(node);
        if (node.querySelectorAll) found.push(...node.querySelectorAll("script"));
        for (const script of found) {
          log.push({time: new Date().toISOString(), source: script.src || "Dynamically inserted inline script",
            indicators: inspect(script.textContent || "").map(x => x.name)});
        }
      }
    });
    observer.observe(document.documentElement, {childList: true, subtree: true});
    window[monitorKey] = {log, observer};
  }
  const dynamicLog = window[monitorKey].log.slice(-30);

  return {
    scannedAt: new Date().toISOString(),
    url: location.href,
    hostname: host,
    title: document.title,
    stats: {externalScripts, inlineScripts, crossOrigin, sameOrigin, httpResources, missingSRI,
      hiddenFrames, inlineHandlers, dynamicScripts: dynamicLog.length},
    suspiciousURLFeatures,
    findings,
    totalResources: resources.length,
    resources: resources.slice(0, 100),
    dynamicLog
  };
}

function buildReport(page, backend) {
  const backendScore = Number.isFinite(backend?.risk_score) ? backend.risk_score : null;
  const localWeights = {high: 20, medium: 8, low: 2};
  const localScore = Math.min(100, page.findings.reduce((sum, f) => sum + (Number.isFinite(f.weight) ? f.weight : localWeights[f.severity]), 0));
  const score = backendScore === null ? localScore : Math.max(localScore, backendScore);
  const level = score >= 50 ? "HIGH" : score >= 20 ? "MEDIUM" : "LOW";
  return {
    product: "WebGuard",
    version: "5.0.0",
    scannedAt: page.scannedAt,
    page: {url: page.url, hostname: page.hostname, title: page.title},
    risk: {score, level, source: backend ? "Browser heuristics + local Python backend" : "Browser heuristics only"},
    stats: page.stats,
    suspiciousURLFeatures: page.suspiciousURLFeatures,
    findings: [...page.findings, ...(backend?.findings || [])],
    totalResources: page.totalResources ?? page.resources.length,
    resources: page.resources,
    dynamicActivity: page.dynamicLog,
    backend: backend ? {model_available: backend.model_available, threat_intel_match: backend.threat_intel_match,
      model_label: backend.model_label, model_probability: backend.model_probability} : {available: false},
    limitations: [
      "The extension inspects page structure and inline script text; it does not download and reverse-engineer remote JavaScript files.",
      "A missing SRI attribute, inline handler, or obfuscation-related pattern is not proof of maliciousness.",
      "Dynamic monitoring starts when the first scan is run and does not survive a page reload.",
      "The URL model is a learning aid and must not be treated as a definitive malware verdict."
    ]
  };
}

function renderReport(report) {
  setText("pageTitle", report.page.title || "Untitled page");
  setText("pageUrl", report.page.url);
  setText("riskScore", report.risk.score);
  setText("riskLabel", report.risk.level);
  const badge = document.getElementById("statusBadge");
  badge.textContent = report.risk.level;
  badge.className = `badge ${report.risk.level.toLowerCase()}`;
  const bar = document.getElementById("riskBar");
  bar.style.width = `${report.risk.score}%`;
  bar.style.background = report.risk.level === "HIGH" ? "#dc2626" : report.risk.level === "MEDIUM" ? "#d97706" : "#16a34a";
  const panel = document.getElementById("statusPanel");
  panel.style.borderColor = report.risk.level === "HIGH" ? "#dc2626" : report.risk.level === "MEDIUM" ? "#d97706" : "#16a34a";
  setText("statusText", `${report.findings.length} indicator(s) recorded. Review evidence before drawing conclusions.`);
  for (const [key, id] of Object.entries({
    externalScripts:"externalScripts", inlineScripts:"inlineScripts", crossOrigin:"crossOrigin",
    httpResources:"httpResources", missingSRI:"missingSRI", hiddenFrames:"hiddenFrames",
    inlineHandlers:"inlineHandlers", dynamicScripts:"dynamicScripts"
  })) setText(id, report.stats[key]);
  setText("findingCount", `${report.findings.length} findings`);
  const totalRes = report.totalResources ?? report.resources.length;
  setText("resourceCount", totalRes > report.resources.length
    ? `showing ${report.resources.length} of ${totalRes} resources`
    : `${totalRes} resources`);
  const findings = document.getElementById("findingsList");
  findings.replaceChildren();
  if (!report.findings.length) findings.textContent = "No configured indicators detected.";
  for (const f of report.findings) {
    const box = document.createElement("div"); box.className = "finding";
    const strong = document.createElement("strong"); strong.className = `sev-${f.severity}`; strong.textContent = f.severity.toUpperCase();
    const title = document.createElement("span"); title.textContent = f.category;
    const desc = document.createElement("p"); desc.textContent = f.message;
    const evidence = document.createElement("p"); evidence.textContent = `Evidence: ${f.evidence || "Not supplied"}`;
    box.append(strong, title, desc, evidence); findings.appendChild(box);
  }
  const resources = document.getElementById("resourceList"); resources.replaceChildren();
  if (!report.resources.length) resources.textContent = "No resources found.";
  for (const r of report.resources) {
    const box = document.createElement("div"); box.className = "resource";
    const title = document.createElement("strong"); title.textContent = r.type;
    const url = document.createElement("p"); url.textContent = r.url;
    const indicators = document.createElement("p"); indicators.textContent = `Indicators: ${(r.indicators || []).join(", ") || "None"}`;
    box.append(title, url, indicators); resources.appendChild(box);
  }
}

async function saveHistory(report) {
  await chrome.storage.local.set({webguardLast: report});
  const stored = await chrome.storage.local.get({webguardHistory: []});
  const history = [report, ...stored.webguardHistory].slice(0, 10);
  await chrome.storage.local.set({webguardHistory: history});
}
async function renderHistory() {
  const stored = await chrome.storage.local.get({webguardHistory: []});
  const root = document.getElementById("historyList"); root.replaceChildren();
  if (!stored.webguardHistory.length) { root.textContent = "No saved scans."; return; }
  for (const item of stored.webguardHistory) {
    const box = document.createElement("div"); box.className = "history-item";
    const title = document.createElement("strong"); title.textContent = `${item.risk.level} · ${item.risk.score}/100`;
    const url = document.createElement("p"); url.textContent = item.page.hostname;
    const date = document.createElement("p"); date.textContent = new Date(item.scannedAt).toLocaleString();
    box.append(title, url, date); root.appendChild(box);
  }
}
async function clearHistory() {
  await chrome.storage.local.set({webguardHistory: []});
  await renderHistory();
}
function downloadReport() {
  if (!latestReport) return;
  const blob = new Blob([JSON.stringify(latestReport, null, 2)], {type: "application/json"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url;
  a.download = `webguard-report-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
  a.click(); URL.revokeObjectURL(url);
}