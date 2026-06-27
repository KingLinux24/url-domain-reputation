import joblib
import numpy as np
import pandas as pd
from src.features.build_features import build_features

clf = joblib.load("src/models/url_rf.joblib")
le = joblib.load("src/models/label_encoder.joblib")

def score_url(url: str) -> dict:
    feats = build_features(url)
    X = pd.DataFrame([feats])

    proba = clf.predict_proba(X)[0]
    idx = np.argmax(proba)

    label = le.inverse_transform([idx])[0]
    confidence = float(proba[idx])

    risk = int(confidence * 100) if label != "benign" else int((1 - confidence) * 30)

    importances = clf.feature_importances_
    top_feats = sorted(
        zip(X.columns, importances),
        key=lambda x: x[1],
        reverse=True
    )[:5]

    return {
        "url": url,
        "label": label,
        "confidence": round(confidence, 3),
        "risk_score": risk,
        "top_features": [f[0] for f in top_feats]
    }
