"""Train and evaluate the AETHRIX phishing URL classification model."""

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.services.url_scanner import extract_url_features, feature_vector_from_dict, validate_and_normalize_url  # noqa: E402

DATASET_PATH = Path(__file__).resolve().parent / "dataset" / "sample_urls.csv"
ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"


def train_and_save() -> dict:
    df = pd.read_csv(DATASET_PATH)
    X = []
    y = []
    for _, row in df.iterrows():
        normalized, hostname, _ = validate_and_normalize_url(str(row["url"]))
        feats = extract_url_features(normalized, hostname)
        X.append(feature_vector_from_dict(feats))
        y.append(int(row["label"]))

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("clf", RandomForestClassifier(n_estimators=120, random_state=42)),
        ]
    )
    pipeline.fit(X_train, y_train)
    preds = pipeline.predict(X_test)

    metrics = {
        "dataset": "sample_urls.csv (demonstration labeled URLs)",
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_test, preds).tolist(),
    }

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, ARTIFACTS_DIR / "phishing_model.joblib")
    (ARTIFACTS_DIR / "model_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print("Model trained successfully:", json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    train_and_save()
