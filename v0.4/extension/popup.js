
document.addEventListener("DOMContentLoaded", () => {
    const scanButton = document.getElementById("scanButton");

    scanButton.addEventListener("click", scanCurrentWebsite);
});

async function scanCurrentWebsite() {
    const scanButton = document.getElementById("scanButton");
    const scanMessage = document.getElementById("scanMessage");

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";
    scanMessage.textContent = "Analysing webpage resources...";

    try {
        const tabs = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        const tab = tabs[0];

        if (!tab || !tab.id || !tab.url) {
            throw new Error("No active webpage was found.");
        }

        if (!/^https?:\/\//i.test(tab.url)) {
            throw new Error(
                "WebGuard can scan HTTP and HTTPS webpages only. Browser internal pages are restricted."
            );
        }

        const results = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: analyzePage
        });

        if (!results || !results[0] || !results[0].result) {
            throw new Error("The webpage analysis returned no results.");
        }

        displayResults(results[0].result);

        scanMessage.textContent =
            "Scan completed successfully.";

    } catch (error) {
        console.error("WebGuard scan error:", error);

        scanMessage.textContent = error.message;

        document.getElementById("statusBadge").textContent =
            "SCAN FAILED";

        document.getElementById("statusText").textContent =
            error.message;

        document.getElementById("statusPanel").className =
            "status-panel warning";

    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "Scan Current Website";
    }
}


/*
 * This function runs inside the webpage's isolated
 * extension execution environment.
 *
 * All helper functions are defined inside it because
 * Chrome injects this function independently.
 */

function analyzePage() {

    const stateKey = "__WEBGUARD_V4_STATE__";

    const patterns = [
        {
            name: "Dynamic code execution",
            regex: /\beval\s*\(/
        },
        {
            name: "Encoded data decoding",
            regex: /\batob\s*\(/
        },
        {
            name: "Character code generation",
            regex: /String\s*\.\s*fromCharCode\s*\(/
        },
        {
            name: "Document writing",
            regex: /\bdocument\s*\.\s*write\s*\(/
        },
        {
            name: "Function constructor",
            regex: /\bnew\s+Function\s*\(/
        },
        {
            name: "Potential script insertion",
            regex: /\.innerHTML\s*=/
        }
    ];

    function inspectCode(code) {
        const matches = [];

        if (!code) return matches;

        for (const pattern of patterns) {
            if (pattern.regex.test(code)) {
                matches.push(pattern.name);
            }
        }

        return matches;
    }

    function getHost(url) {
        try {
            return new URL(url).hostname;
        } catch {
            return "Unknown";
        }
    }

    function isHiddenFrame(frame) {
        const style = getComputedStyle(frame);
        const rect = frame.getBoundingClientRect();

        return (
            style.display === "none" ||
            style.visibility === "hidden" ||
            Number(style.opacity) === 0 ||
            rect.width === 0 ||
            rect.height === 0
        );
    }

    // Create monitoring state only once per page.

    if (!window[stateKey]) {

        const state = {
            dynamicLog: [],
            observerInstalled: false
        };

        state.recordScript = function(script) {

            const src = script.src || "";
            const code = script.textContent || "";

            const codeIndicators = inspectCode(code);

            const entry = {
                type: src ? "External script" : "Inline script",
                source: src || "Dynamically inserted inline script",
                host: src ? getHost(src) : "Inline",
                indicators: codeIndicators,
                time: new Date().toLocaleTimeString()
            };

            state.dynamicLog.push(entry);

            // Keep the log limited to the latest 50 events.

            if (state.dynamicLog.length > 50) {
                state.dynamicLog.shift();
            }
        };

        const observer = new MutationObserver(mutations => {

            for (const mutation of mutations) {

                for (const node of mutation.addedNodes) {

                    if (node.nodeType !== Node.ELEMENT_NODE) {
                        continue;
                    }

                    if (node.tagName === "SCRIPT") {
                        state.recordScript(node);
                    }

                    if (node.querySelectorAll) {

                        const scripts =
                            node.querySelectorAll("script");

                        scripts.forEach(script => {
                            state.recordScript(script);
                        });
                    }
                }
            }
        });

        observer.observe(document.documentElement, {
            childList: true,
            subtree: true
        });

        state.observerInstalled = true;

        window[stateKey] = state;
    }

    const state = window[stateKey];

    // Analyse existing scripts.

    const scripts = Array.from(
        document.querySelectorAll("script")
    );

    const resources = [];

    const stats = {
        externalScripts: 0,
        inlineScripts: 0,
        sameOrigin: 0,
        crossOrigin: 0,
        httpResources: 0,
        missingSRI: 0,
        asyncScripts: 0,
        deferScripts: 0,
        dynamicScripts: state.dynamicLog.length
    };

    const findings = [];

    let suspiciousCodeCount = 0;
    let hiddenFrames = 0;
    let eventHandlers = 0;

    const currentOrigin = location.origin;

    for (const script of scripts) {

        const src = script.src || "";
        const code = script.textContent || "";

        const indicators = inspectCode(code);

        const resource = {
            name: src
                ? getHost(src)
                : "Inline script",
            type: src ? "External" : "Inline",
            origin: src ? "External" : "Current page",
            indicators: indicators.join(", ") || "None"
        };

        if (src) {

            stats.externalScripts++;

            try {
                const url = new URL(src);

                if (url.origin === currentOrigin) {
                    stats.sameOrigin++;
                    resource.origin = "Same-origin";
                } else {
                    stats.crossOrigin++;
                    resource.origin = "Cross-origin";
                }

                if (url.protocol === "http:") {
                    stats.httpResources++;
                    findings.push(
                        "Script loaded using insecure HTTP: " + url.hostname
                    );

                    resource.indicators =
                        resource.indicators === "None"
                            ? "HTTP connection"
                            : resource.indicators + ", HTTP";
                }

            } catch {
                resource.origin = "Unknown";
            }

            if (!script.integrity) {
                stats.missingSRI++;

                findings.push(
                    "External script without SRI: " + resource.name
                );

                resource.indicators =
                    resource.indicators === "None"
                        ? "Missing SRI"
                        : resource.indicators + ", Missing SRI";
            }

            if (script.async) {
                stats.asyncScripts++;
            }

            if (script.defer) {
                stats.deferScripts++;
            }

        } else {

            stats.inlineScripts++;

            if (indicators.length > 0) {
                suspiciousCodeCount += indicators.length;

                findings.push(
                    "Inline script contains: " +
                    indicators.join(", ")
                );
            }
        }

        resources.push(resource);
    }

    // Check hidden iframes.

    const frames = Array.from(
        document.querySelectorAll("iframe")
    );

    for (const frame of frames) {

        if (isHiddenFrame(frame)) {
            hiddenFrames++;
        }
    }

    if (hiddenFrames > 0) {
        findings.push(
            hiddenFrames + " hidden iframe(s) detected."
        );
    }

    // Count inline event handlers.

    const allElements = document.querySelectorAll("*");

    for (const element of allElements) {

        for (const attribute of element.attributes) {

            if (/^on[a-z]+$/i.test(attribute.name)) {
                eventHandlers++;
            }
        }
    }

    if (eventHandlers > 0) {
        findings.push(
            eventHandlers +
            " inline event handler(s) found."
        );
    }

    // Calculate heuristic risk score.

    let risk = 0;

    risk += Math.min(suspiciousCodeCount * 12, 48);
    risk += Math.min(hiddenFrames * 5, 15);
    risk += Math.min(eventHandlers, 10);
    risk += Math.min(stats.httpResources * 8, 20);
    risk += Math.min(stats.missingSRI * 3, 12);
    risk += Math.min(state.dynamicLog.length * 2, 10);

    risk = Math.min(risk, 100);

    let level = "Low";

    if (risk >= 50) {
        level = "High";
    } else if (risk >= 25) {
        level = "Medium";
    }

    if (findings.length === 0) {
        findings.push(
            "No configured suspicious indicators were detected."
        );
    }

    return {
        stats,
        resources,
        findings,
        risk,
        level,
        dynamicLog: state.dynamicLog,
        hiddenFrames,
        eventHandlers,
        scannedAt: new Date().toLocaleString()
    };
}


/*
 * Display analysis results in the popup dashboard.
 */

function displayResults(data) {

    const stats = data.stats;

    const statIds = {
        externalScripts: "externalScripts",
        inlineScripts: "inlineScripts",
        sameOrigin: "sameOrigin",
        crossOrigin: "crossOrigin",
        httpResources: "httpResources",
        missingSRI: "missingSRI",
        asyncScripts: "asyncScripts",
        deferScripts: "deferScripts"
    };

    for (const [key, id] of Object.entries(statIds)) {

        document.getElementById(id).textContent =
            stats[key];
    }

    // Risk score.

    document.getElementById("riskScore").textContent =
        data.risk + "/100";

    document.getElementById("riskLabel").textContent =
        data.level + " risk - Heuristic assessment";

    const riskBar = document.getElementById("riskBar");

    riskBar.style.width = data.risk + "%";

    riskBar.className = "progress-bar";

    if (data.level === "Medium") {
        riskBar.classList.add("medium");
    }

    if (data.level === "High") {
        riskBar.classList.add("high");
    }

    // Security status.

    const statusPanel =
        document.getElementById("statusPanel");

    const statusBadge =
        document.getElementById("statusBadge");

    const statusText =
        document.getElementById("statusText");

    statusPanel.className = "status-panel";

    if (data.risk >= 50) {

        statusPanel.classList.add("danger");
        statusBadge.textContent = "HIGH RISK";

        statusText.textContent =
            "Multiple security indicators require investigation.";

    } else if (data.risk >= 25) {

        statusPanel.classList.add("warning");
        statusBadge.textContent = "REVIEW REQUIRED";

        statusText.textContent =
            "Potential security indicators were detected.";

    } else if (data.risk > 0) {

        statusPanel.classList.add("warning");
        statusBadge.textContent = "LOW RISK";

        statusText.textContent =
            "Some indicators were detected. Review the findings.";

    } else {

        statusPanel.classList.add("safe");
        statusBadge.textContent = "NO INDICATORS";

        statusText.textContent =
            "No configured suspicious indicators were detected.";
    }

    // Resource details table.

    const resourceList =
        document.getElementById("resourceList");

    resourceList.replaceChildren();

    if (data.resources.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 4;
        cell.textContent = "No scripts found.";

        row.appendChild(cell);
        resourceList.appendChild(row);

    } else {

        data.resources.slice(0, 100).forEach(resource => {

            const row = document.createElement("tr");

            const values = [
                resource.name,
                resource.type,
                resource.origin,
                resource.indicators
            ];

            values.forEach(value => {

                const cell = document.createElement("td");

                // Use textContent to avoid interpreting
                // webpage content as HTML.

                cell.textContent = value;

                row.appendChild(cell);
            });

            resourceList.appendChild(row);
        });
    }

    // Security findings.

    const findingsList =
        document.getElementById("findingsList");

    findingsList.replaceChildren();

    data.findings.forEach(finding => {

        const item = document.createElement("li");

        item.textContent = finding;

        findingsList.appendChild(item);
    });

    // Dynamic activity log.

    const dynamicLog =
        document.getElementById("dynamicLog");

    dynamicLog.replaceChildren();

    if (data.dynamicLog.length === 0) {

        const message = document.createElement("p");

        message.textContent =
            "No dynamic scripts recorded since monitoring started.";

        dynamicLog.appendChild(message);

    } else {

        data.dynamicLog.slice(-20).forEach(entry => {

            const item = document.createElement("p");

            item.textContent =
                "[" + entry.time + "] " +
                entry.type + " | " +
                entry.host + " | " +
                (entry.indicators.join(", ") || "No code indicators");

            dynamicLog.appendChild(item);
        });
    }

    document.getElementById("scanMessage").textContent =
        "Last scanned: " + data.scannedAt;
}

