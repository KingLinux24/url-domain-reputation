import pandas as pd
from pathlib import Path
from src.score.predict import score_url

def score_file(in_csv: Path, out_csv: Path):
    df = pd.read_csv(in_csv)
    results = [score_url(u) for u in df["url"]]
    out = pd.DataFrame(results)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(out_csv, index=False)
    return out
