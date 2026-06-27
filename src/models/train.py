from pathlib import Path
import pandas as pd
import joblib

from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

from src.features.build_dataset import build_dataset

DATA = Path("data/raw/urls.csv")
OUT = Path("src/models")
OUT.mkdir(parents=True, exist_ok=True)

def main():
    raw = pd.read_csv(DATA)
    df = build_dataset(raw)

    X = df.drop(columns=["label"])
    y = df["label"]

    le = LabelEncoder()
    y_enc = le.fit_transform(y)

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y_enc, test_size=0.2, random_state=42, stratify=y_enc
    )

    clf = RandomForestClassifier(
        n_estimators=400,
        random_state=42,
        n_jobs=-1
    )
    clf.fit(X_tr, y_tr)

    preds = clf.predict(X_te)
    print(classification_report(y_te, preds, target_names=le.classes_))

    joblib.dump(clf, OUT / "url_rf.joblib")
    joblib.dump(le, OUT / "label_encoder.joblib")

if __name__ == "__main__":
    main()
