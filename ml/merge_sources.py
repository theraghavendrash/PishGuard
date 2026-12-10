#!/usr/bin/env python
"""Merge the separate Kaggle CSVs into one file with a 'source' column.

    python ml/merge_sources.py                      (reads datasets/, writes datasets/merged.csv)

Prints each source's columns and raw label counts so you can CHECK what the labels mean.
phishing_email.csv is skipped on purpose: it is a pre-merged copy and would duplicate emails.
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {"CEAS_08.csv": "ceas08", "Enron.csv": "enron", "Ling.csv": "ling",
           "Nazario.csv": "nazario", "Nigerian_Fraud.csv": "nigerian_fraud",
           "SpamAssasin.csv": "spamassassin"}


def col(columns, *names):
    low = {c.lower().strip(): c for c in columns}
    for n in names:
        if n in low:
            return low[n]
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(ROOT / "datasets"))
    ap.add_argument("--out", default=str(ROOT / "datasets" / "merged.csv"))
    args = ap.parse_args()

    frames = []
    for fname, source in SOURCES.items():
        path = Path(args.dir) / fname
        if not path.exists():
            print(f"[skip] {fname} not found")
            continue
        df = pd.read_csv(path, encoding_errors="replace", low_memory=False)
        label = col(df.columns, "label", "email type", "class")
        subject, body = col(df.columns, "subject"), col(df.columns, "body", "text", "email text", "message")
        if label is None or (subject is None and body is None):
            print(f"[skip] {fname}: cannot find label/text columns. Columns: {list(df.columns)}")
            continue
        text = pd.Series("", index=df.index)
        if subject:
            text = text + df[subject].fillna("").astype(str) + "\n"
        if body:
            text = text + df[body].fillna("").astype(str)
        date_col = col(df.columns, "date")
        out = pd.DataFrame({"text": text, "label": df[label], "source": source,
                            "date": df[date_col].astype(str) if date_col else ""})
        print(f"\n== {fname} -> source '{source}': {len(out)} rows; columns {list(df.columns)}")
        print("   raw label counts:", out["label"].value_counts(dropna=False).to_dict())
        frames.append(out)

    if not frames:
        sys.exit("Nothing merged. Check --dir.")
    merged = pd.concat(frames, ignore_index=True)
    merged.to_csv(args.out, index=False)
    print(f"\nWrote {args.out}: {len(merged)} rows from {len(frames)} sources")


if __name__ == "__main__":
    main()
