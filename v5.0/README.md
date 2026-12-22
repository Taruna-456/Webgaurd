# WebGuard v5.0

WebGuard is a student cybersecurity project consisting of a Chromium Manifest V3 browser extension and an optional local Python analysis API.

## Features

- Inspects inline JavaScript text for selected risky patterns.
- Inventories page scripts and resource URLs.
- Flags insecure HTTP resources, missing SRI attributes, hidden iframes and inline event handlers.
- Monitors dynamically inserted scripts after the first scan (current page context only).
- Computes an explainable heuristic score.
- Optionally sends URL and page indicator metadata to a local FastAPI service.
- Includes a demonstration ML training pipeline, local scan history and JSON report export.

## Project layout

- `extension/` — load this folder as an unpacked extension in Brave.
- `backend/` — local FastAPI service and training script.
- `backend/data/training_urls.csv` — synthetic demonstration dataset.

## 1. Load the extension

1. Open `brave://extensions`.
2. Enable Developer mode.
3. Choose **Load unpacked**.
4. Select the `extension` folder from this project.
5. Open an ordinary HTTPS or HTTP webpage and click WebGuard.

## 2. Start the optional Python backend (macOS)

Open Terminal:

```bash
cd ~/Documents/WebGuard/versions/v5.0/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8765
```

Check the service at `http://127.0.0.1:8765/health`.

The extension can still perform browser-side heuristic analysis when the backend is not running.

## 3. Train the demonstration model

In a second Terminal window:

```bash
cd ~/Documents/WebGuard/versions/v5.0/backend
source .venv/bin/activate
python train_model.py
```

This creates `url_model.joblib`. Restart the backend after training.

**Important:** the included CSV is synthetic demonstration data. Its evaluation scores are not evidence of real-world detection performance. Replace it with a properly sourced, labelled, deduplicated dataset and evaluate on a held-out dataset before making performance claims.

## Risk-score interpretation

The score is a rule-based investigation-priority score, not a probability. Missing SRI, inline event handlers, Base64 decoding and similar patterns can occur on legitimate sites. Review the evidence and context.

## Important limitations

- The extension does not download or reverse-engineer remote JavaScript files.
- Static patterns can produce false positives and false negatives.
- Dynamic monitoring starts only when a scan is initiated and is lost on page reload.
- The local threat-intelligence list contains reserved demonstration domains, not a live threat feed.
- The ML model is optional and uses synthetic sample data by default.
- This tool does not sandbox, sanitize or make webpages safe to open.
- The backend binds to localhost. Do not expose it publicly without authentication and security review.

## Suggested final evaluation

Test benign and controlled demonstration pages. Record true positives, false positives, true negatives and false negatives. Report precision, recall, F1-score and confusion matrix. Clearly separate synthetic model-demo results from real-world validation.
