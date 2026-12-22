# WebGuard

WebGuard is a student cybersecurity project consisting of a Chromium Manifest V3 browser extension and an optional local Python analysis API. It acts as a lightweight safety inspector for webpages, scanning behind-the-scenes code and resource metadata to highlight potential red flags and assign an explainable risk score from 0 to 100.

## Version History

* **v0.1.0 & v0.2.0 → Upgraded to v0.3.0:** The initial prototypes (v1 and v2) were consolidated and upgraded to **v0.3.0**, introducing the core webpage security analyzer UI, page statistics (scripts, iframes, hidden iframes, event handlers), anomaly listings, and session-based dynamic script monitoring.
* **v0.4.0:** Added a structured resource inventory table, async/defer script tracking, same-origin/cross-origin counts, SRI and HTTP checks, and a flat capped heuristic risk score.
* **v5.0.0 (Current):** Major upgrade introducing weighted and grouped JavaScript pattern detection, subresource-only HTTP/mixed-content checks, an optional local FastAPI backend (`app.py`), a demonstration machine-learning URL classifier (`train_model.py`), persistent scan history (`chrome.storage.local`), and JSON report exports.

## Features (v5.0)

* Inspects inline JavaScript text for selected risky patterns (e.g., `eval()`, `new Function()`, `innerHTML`, `document.write()`, `atob()`, `String.fromCharCode()`, `decodeURIComponent()`).
* Inventories page scripts and resource URLs.
* Flags insecure HTTP resources, mixed content, missing Subresource Integrity (SRI) attributes, hidden/zero-size iframes, and inline event handlers.
* Monitors dynamically inserted scripts after the first scan using a `MutationObserver` (current page context only).
* Computes an explainable, weighted heuristic risk score (0–100).
* Optionally sends URL and page indicator metadata to a local FastAPI service for URL heuristics, a demo blocklist check, and a demonstration ML model classification.
* Saves recent scan history locally and supports downloading JSON reports.
* Includes a harmless controlled test page (`webguard_test_page.html`) containing all tracked patterns for verifying each detector.

## Project Layout

* `extension/` — Load this folder as an unpacked extension in Brave/Chrome (`manifest.json`, `popup.html`, `popup.css`, `popup.js`).
* `backend/` — Local FastAPI service (`app.py`), dependencies (`requirements.txt`), and ML training script (`train_model.py`).
* `backend/data/training_urls.csv` — Synthetic demonstration dataset.
* `webguard_test_page.html` — Harmless local test page for verifying each detector.

## 1. Load the Extension

1. Open `brave://extensions` (or `chrome://extensions`).
2. Enable **Developer mode**.
3. Choose **Load unpacked**.
4. Select the `extension` folder from this project.
5. Open an ordinary HTTP or HTTPS webpage and click **WebGuard** to run a scan.

## 2. Start the Optional Python Backend (macOS)

Open Terminal:

```bash
cd ~/Documents/WebGuard/versions/v5.0/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8765
```

Check the service at `http://127.0.0.1:8765/health`.

The extension automatically falls back to browser-side heuristic analysis when the backend is not running.

## 3. Train the Demonstration Model

In a second Terminal window:

```bash
cd ~/Documents/WebGuard/versions/v5.0/backend
source .venv/bin/activate
python train_model.py
```

This creates `url_model.joblib`. Restart the backend after training.

**Important:** The included CSV is synthetic demonstration data. Its evaluation scores are not evidence of real-world detection performance. Replace it with a properly sourced, labelled, deduplicated dataset and evaluate on a held-out dataset before making performance claims.

## Risk-Score Interpretation

The score is a rule-based investigation-priority score, not a probability. Missing SRI, inline event handlers, Base64 decoding, and similar patterns can occur on legitimate sites. Always review the evidence and context before drawing conclusions.

## Important Limitations

* The extension does not download or reverse-engineer remote JavaScript files.
* Static patterns can produce false positives and false negatives.
* Dynamic monitoring starts only when a scan is initiated and is lost on page reload.
* The local threat-intelligence list contains reserved demonstration domains, not a live threat feed.
* The ML model is optional and uses synthetic sample data by default.
* This tool does not sandbox, sanitize, or make webpages safe to open.
* The backend binds to localhost (`127.0.0.1`). Do not expose it publicly without authentication and security review.

## Suggested Final Evaluation

Test benign and controlled demonstration pages. Record true positives, false positives, true negatives, and false negatives. Report precision, recall, F1-score, and the confusion matrix. Clearly separate synthetic model-demo results from real-world validation.