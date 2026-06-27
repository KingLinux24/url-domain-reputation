import pandas as pd
from src.features.build_features import build_features

def build_dataset(df: pd.DataFrame):
    rows = []
    for _, r in df.iterrows():
        feats = build_features(r["url"])
        feats["label"] = r["label"]
        rows.append(feats)
    return pd.DataFrame(rows)
