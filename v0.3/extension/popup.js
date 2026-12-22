
const scanButton = document.getElementById("scanButton");

scanButton.addEventListener("click", scanCurrentPage);


// ==========================================
// MAIN SCANNER
// ==========================================

async function scanCurrentPage() {

    const loading = document.getElementById("loading");
    const results = document.getElementById("results");

    scanButton.disabled = true;

    loading.classList.remove("hidden");
    results.classList.add("hidden");

    try {

        const tabs = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        const tab = tabs[0];

        if (!tab || !tab.id) {
            throw new Error("No active browser tab found.");
        }

        const response = await chrome.scripting.executeScript({

            target: {
                tabId: tab.id
            },

            func: analyzePage

        });

        const data = response[0].result;

        displayResults(data);

    } catch (error) {

        alert("Unable to scan this page: " + error.message);

    } finally {

        loading.classList.add("hidden");
        scanButton.disabled = false;

    }

}


// ==========================================
// WEBPAGE ANALYSIS AND DYNAMIC MONITORING
// ==========================================

function analyzePage() {

    const STATE_KEY = "__WEBGUARD_MONITOR_V3__";

    let state = window[STATE_KEY];


    // Initialize monitoring only once per page session.

    if (!state) {

        state = {

            dynamicScripts: [],

            seenScripts: new WeakSet(),

            startedAt: new Date().toISOString(),

            observer: null

        };

        window[STATE_KEY] = state;


        // Start observing before collecting initial statistics.

        state.observer = new MutationObserver(mutations => {

            for (const mutation of mutations) {

                for (const node of mutation.addedNodes) {

                    if (node.nodeType !== Node.ELEMENT_NODE) {
                        continue;
                    }

                    const scripts = [];

                    // Check whether the added element is a script.

                    if (node.tagName === "SCRIPT") {
                        scripts.push(node);
                    }

                    // Check for scripts nested inside added elements.

                    if (node.querySelectorAll) {

                        scripts.push(
                            ...node.querySelectorAll("script")
                        );

                    }

                    for (const script of scripts) {

                        if (state.seenScripts.has(script)) {
                            continue;
                        }

                        state.seenScripts.add(script);

                        const source = script.src || null;

                        const code = script.textContent || "";

                        const suspiciousPatterns = [
                            /\beval\s*\(/i,
                            /\batob\s*\(/i,
                            /String\.fromCharCode/i,
                            /document\.write\s*\(/i
                        ];

                        const matches = suspiciousPatterns
                            .filter(pattern => pattern.test(code))
                            .length;

                        state.dynamicScripts.push({

                            type: source ? "External" : "Inline",

                            source: source || "Inline JavaScript",

                            suspiciousCodePatterns: matches,

                            timestamp: new Date().toLocaleTimeString()

                        });

                        // Keep the most recent 50 records.

                        if (state.dynamicScripts.length > 50) {

                            state.dynamicScripts.shift();

                        }

                    }

                }

            }

        });


        state.observer.observe(document, {

            childList: true,

            subtree: true

        });

    }


    // ======================================
    // INITIAL PAGE STATISTICS
    // ======================================

    const scripts = Array.from(
        document.querySelectorAll("script")
    );

    const externalScripts = scripts.filter(
        script => script.src
    );

    const inlineScripts = scripts.filter(
        script => !script.src
    );


    // ======================================
    // IFRAME ANALYSIS
    // ======================================

    const iframes = Array.from(
        document.querySelectorAll("iframe")
    );

    const hiddenIframes = iframes.filter(iframe => {

        const style = window.getComputedStyle(iframe);

        const rect = iframe.getBoundingClientRect();

        return (

            style.display === "none" ||

            style.visibility === "hidden" ||

            Number(style.opacity) === 0 ||

            rect.width === 0 ||

            rect.height === 0

        );

    });


    // ======================================
    // EVENT HANDLER ANALYSIS
    // ======================================

    const elements = Array.from(
        document.querySelectorAll("*")
    ).slice(0, 3000);

    let eventHandlers = 0;

    for (const element of elements) {

        for (const attribute of element.attributes) {

            if (/^on/i.test(attribute.name)) {

                eventHandlers++;

            }

        }

    }


    // ======================================
    // STATIC JAVASCRIPT PATTERN ANALYSIS
    // ======================================

    const suspiciousPatterns = [

        {
            pattern: /\beval\s*\(/i,
            name: "Use of eval() in inline JavaScript"
        },

        {
            pattern: /\batob\s*\(/i,
            name: "Base64 decoding in inline JavaScript"
        },

        {
            pattern: /String\.fromCharCode/i,
            name: "Character-code based string construction"
        },

        {
            pattern: /document\.write\s*\(/i,
            name: "Use of document.write()"
        },

        {
            pattern: /(?:%[0-9a-f]{2}){8,}/i,
            name: "Long URL-encoded sequence"
        }

    ];


    const indicators = [];

    for (const script of inlineScripts) {

        const code = script.textContent || "";

        for (const item of suspiciousPatterns) {

            if (item.pattern.test(code)) {

                indicators.push(item.name);

            }

        }

    }


    // ======================================
    // OTHER INDICATORS
    // ======================================

    if (hiddenIframes.length > 0) {

        indicators.push(
            "Hidden iframe elements detected"
        );

    }

    if (eventHandlers > 10) {

        indicators.push(
            "High number of inline event handlers"
        );

    }

    if (externalScripts.length > 10) {

        indicators.push(
            "Large number of external scripts"
        );

    }


    // ======================================
    // DYNAMIC SCRIPT ANALYSIS
    // ======================================

    const dynamicScripts = state.dynamicScripts.length;

    if (dynamicScripts > 0) {

        indicators.push(
            "Dynamically inserted script elements detected"
        );

    }

    const suspiciousDynamicScripts = state.dynamicScripts
        .filter(script => script.suspiciousCodePatterns > 0)
        .length;

    if (suspiciousDynamicScripts > 0) {

        indicators.push(
            "Suspicious patterns in dynamically inserted inline scripts"
        );

    }


    // ======================================
    // RISK SCORING
    // ======================================

    let riskScore = 0;

    riskScore += hiddenIframes.length * 20;

    riskScore += Math.min(eventHandlers, 20);

    riskScore += Math.min(externalScripts.length, 10);

    riskScore += indicators.filter(
        item => item.includes("eval")
    ).length * 20;

    riskScore += indicators.filter(
        item => item.includes("Base64")
    ).length * 10;

    // Dynamic script insertion contribution.

    riskScore += Math.min(dynamicScripts, 3) * 10;

    riskScore += suspiciousDynamicScripts * 15;

    riskScore = Math.min(riskScore, 100);


    let riskLevel = "Low";

    if (riskScore >= 50) {

        riskLevel = "High";

    } else if (riskScore >= 20) {

        riskLevel = "Medium";

    }


    // ======================================
    // RETURN SCAN REPORT
    // ======================================

    return {

        url: location.href,

        title: document.title,

        externalScripts: externalScripts.length,

        inlineScripts: inlineScripts.length,

        dynamicScripts: dynamicScripts,

        iframes: iframes.length,

        hiddenIframes: hiddenIframes.length,

        eventHandlers: eventHandlers,

        indicators: [...new Set(indicators)],

        activityLog: state.dynamicScripts,

        riskScore: riskScore,

        riskLevel: riskLevel

    };

}


// ==========================================
// DISPLAY RESULTS
// ==========================================

function displayResults(data) {

    document.getElementById("results")
        .classList.remove("hidden");

    const riskLevel = document.getElementById("riskLevel");

    const riskScore = document.getElementById("riskScore");

    riskLevel.textContent = data.riskLevel + " Risk";

    riskScore.textContent = data.riskScore + "/100";


    document.getElementById("externalScripts")
        .textContent = data.externalScripts;

    document.getElementById("inlineScripts")
        .textContent = data.inlineScripts;

    document.getElementById("dynamicScripts")
        .textContent = data.dynamicScripts;

    document.getElementById("iframes")
        .textContent = data.iframes;

    document.getElementById("hiddenIframes")
        .textContent = data.hiddenIframes;

    document.getElementById("eventHandlers")
        .textContent = data.eventHandlers;


    const indicatorList = document.getElementById("indicators");

    const cleanMessage = document.getElementById("cleanMessage");

    indicatorList.replaceChildren();

    riskLevel.classList.remove("clean-text", "alert-text");

    riskScore.classList.remove("clean-text", "alert-text");


    // ======================================
    // GREEN OR RED RESULT
    // ======================================

    if (data.indicators.length === 0) {

        cleanMessage.textContent =
            "✓ No suspicious indicators detected.";

        cleanMessage.classList.remove("hidden");

        indicatorList.classList.add("hidden");

        riskLevel.classList.add("clean-text");

        riskScore.classList.add("clean-text");

    } else {

        cleanMessage.classList.add("hidden");

        indicatorList.classList.remove("hidden");

        riskLevel.classList.add("alert-text");

        riskScore.classList.add("alert-text");

        data.indicators.forEach(indicator => {

            const item = document.createElement("li");

            item.textContent = "⚠ " + indicator;

            indicatorList.appendChild(item);

        });

    }


    // ======================================
    // DYNAMIC ACTIVITY LOG
    // ======================================

    const activityLog = document.getElementById("activityLog");

    activityLog.replaceChildren();

    if (data.activityLog.length === 0) {

        const message = document.createElement("p");

        message.className = "empty-log";

        message.textContent =
            "No dynamic scripts detected yet.";

        activityLog.appendChild(message);

    } else {

        data.activityLog.slice().reverse().forEach(script => {

            const entry = document.createElement("div");

            entry.className = "activity-entry";

            const title = document.createElement("div");

            title.className = "activity-title";

            title.textContent =
                "⚠ New " + script.type + " script inserted";


            const source = document.createElement("div");

            source.className = "activity-source";

            source.textContent = "Source: " + script.source;


            const time = document.createElement("div");

            time.className = "activity-time";

            time.textContent = "Time: " + script.timestamp;


            entry.appendChild(title);

            entry.appendChild(source);

            entry.appendChild(time);


            if (script.suspiciousCodePatterns > 0) {

                const warning = document.createElement("div");

                warning.className = "activity-title";

                warning.textContent =
                    "Suspicious code patterns: " +
                    script.suspiciousCodePatterns;

                entry.appendChild(warning);

            }

            activityLog.appendChild(entry);

        });

    }

}

