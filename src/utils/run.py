from pathlib import Path
from src.score.batch import score_file
from src.reporting.write_md import write

def main():
    out = score_file(
        Path("data/raw/urls.csv"),
        Path("data/processed/scored_urls.csv")
    )
    write(out.to_dict(orient="records"), Path("docs/examples/url_report.md"))

if __name__ == "__main__":
    main()
