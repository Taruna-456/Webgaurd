from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "url_model.joblib"

app = FastAPI(title="WebGuard Local Analysis API", version="5.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Localhost-only service; do not expose this API publicly.
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)

# The ML finding is only raised when the model is quite sure. The demo model is trained on
# very few synthetic URLs, so low-confidence "suspicious" results are ignored (false positives).
ML_ALERT_THRESHOLD = 0.85

# Small illustrative local denylist for safe demonstrations only.
# Replace with a maintained, verified feed before operational use.
DEMO_BAD_DOMAINS = {
    "webguard-test-malware.invalid",
    "phishing-demo.invalid",
}

class PageScan(BaseModel):
    url: str
    hostname: str
    title: str = ""
    suspiciousURLFeatures: dict[str, Any] = Field(default_factory=dict)
    stats: dict[str, int] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)

@lru_cache(maxsize=1)
def load_model():
    # Cached: the model file is read once per server start (restart after retraining).
    try:
        import joblib
        if MODEL_PATH.exists():
            return joblib.load(MODEL_PATH)
    except Exception:
        return None
    return None

def url_features(url: str, hostname: str) -> list[float]:
    host = hostname.lower()
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    return [
        float(len(url)),
        float(len(host)),
        float(host.count(".")),
        float(url.count("@")),
        float(url.count("-")),
        float(is_ip),
        float("xn--" in host),
        float(url.lower().startswith("https://")),
        float(sum(ch.isdigit() for ch in host)),
        float(bool(re.search(r"https?://[^/]+:\d{2,5}", url))),
    ]

def heuristic_url_findings(hostname: str, features: dict[str, Any]):
    findings = []
    if hostname.lower() in DEMO_BAD_DOMAINS:
        findings.append({
            "severity": "high",
            "category": "Local threat-intelligence demo",
            "message": "Hostname matches a reserved demonstration indicator.",
            "evidence": hostname,
        })
    if features.get("usesIPAddress"):
        findings.append({
            "severity": "medium",
            "category": "URL analysis",
            "message": "The page uses an IP address instead of a conventional domain name.",
            "evidence": hostname,
        })
    if features.get("hasPunycode"):
        findings.append({
            "severity": "low",
            "category": "URL analysis",
            "message": "The hostname contains punycode; inspect for possible lookalike characters.",
            "evidence": hostname,
        })
    if int(features.get("urlLength", 0)) > 180:
        findings.append({
            "severity": "low",
            "category": "URL analysis",
            "message": "The URL is unusually long.",
            "evidence": f"Length: {features.get('urlLength')}",
        })
    return findings

@app.get("/health")
def health():
    return {"status": "ok", "service": "WebGuard v5.0", "model_available": MODEL_PATH.exists()}

@app.post("/analyze")
def analyze(scan: PageScan):
    features = scan.suspiciousURLFeatures
    findings = heuristic_url_findings(scan.hostname, features)
    model = load_model()
    model_available = model is not None
    model_label = "not_available"
    model_probability = None

    if model is not None:
        try:
            vector = [url_features(scan.url, scan.hostname)]
            prediction = int(model.predict(vector)[0])
            model_label = "suspicious" if prediction == 1 else "benign"
            if hasattr(model, "predict_proba"):
                model_probability = round(float(model.predict_proba(vector)[0][1]), 4)
            if prediction == 1 and (model_probability is None or model_probability >= ML_ALERT_THRESHOLD):
                findings.append({
                    "severity": "low",
                    "weight": 4,
                    "category": "Machine-learning URL classification",
                    "message": "The trained model classified this URL as suspicious.",
                    "evidence": f"Model probability: {model_probability}",
                })
        except Exception as exc:
            model_label = f"model_error: {type(exc).__name__}"

    weights = {"high": 20, "medium": 8, "low": 2}
    combined = list(scan.findings) + findings
    def weight_of(item):
        w = item.get("weight")
        if isinstance(w, (int, float)) and not isinstance(w, bool):
            return w
        return weights.get(str(item.get("severity", "low")).lower(), 2)
    score = int(min(100, sum(weight_of(item) for item in combined)))
    return {
        "risk_score": score,
        "model_available": model_available,
        "model_label": model_label,
        "model_probability": model_probability,
        "threat_intel_match": scan.hostname.lower() in DEMO_BAD_DOMAINS,
        "findings": findings,
        "note": "Heuristics and a student-trained model are indicators, not a definitive malware verdict.",
    }
