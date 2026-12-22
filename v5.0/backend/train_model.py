"""Train a small demonstrator URL classifier from the included CSV.
The included data is synthetic and is for demonstrating the ML pipeline only.
Do not use this model as a production threat detector.
"""
from pathlib import Path
import csv
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

from app import url_features

BASE = Path(__file__).resolve().parent
CSV_PATH = BASE / "data" / "training_urls.csv"
MODEL_PATH = BASE / "url_model.joblib"

X, y = [], []
with CSV_PATH.open(newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle):
        X.append(url_features(row["url"], row["hostname"]))
        y.append(int(row["label"]))

if len(set(y)) < 2 or len(y) < 10:
    raise SystemExit("Training data must contain at least 10 rows and both labels.")

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.25, random_state=42, stratify=y
)
model = RandomForestClassifier(
    n_estimators=150, max_depth=6, random_state=42, class_weight="balanced"
)
model.fit(X_train, y_train)
predictions = model.predict(X_test)
print("Evaluation on the included synthetic demonstration dataset")
print(classification_report(y_test, predictions, target_names=["benign", "suspicious"], zero_division=0))
print("Confusion matrix:")
print(confusion_matrix(y_test, predictions))
joblib.dump(model, MODEL_PATH)
print(f"Saved model: {MODEL_PATH}")
