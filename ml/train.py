#!/usr/bin/env python
"""Train and honestly evaluate PishGuard's text classifiers.

Run from the project root:
    python ml/train.py --data datasets/YourFile.csv --inspect          (look at the columns first)
    python ml/train.py --data datasets/YourFile.csv --text-cols "Email Text" --label-col "Email Type"

Leakage controls: duplicates are removed BEFORE splitting; the split is stratified; TF-IDF lives
inside the Pipeline so it is fit on training data only; models are chosen by cross-validation on
the training set; the test set is used once, for reporting.
"""
import argparse
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix,
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
from app.textclean import clean_text  # noqa: E402  (same function the API will use)

TEXT_CANDIDATES = ["email text", "email_text", "text", "body", "message", "content"]
LABEL_CANDIDATES = ["label", "email type", "email_type", "class", "type", "target"]
POS_WORDS = ("phish", "spam", "malicious", "fraud")
NEG_WORDS = ("safe", "ham", "legit", "benign", "normal")
SEED = 42


def pick(columns, candidates, what):
    lowered = {c.lower().strip(): c for c in columns}
    for cand in candidates:
        if cand in lowered:
            return lowered[cand]
    sys.exit(f"Could not auto-detect the {what} column. Columns are: {list(columns)}. "
             f"Pass it explicitly.")


def to_binary(value):
    s = str(value).strip().lower()
    if s in {"1", "1.0", "true", "yes"}:
        return 1
    if s in {"0", "0.0", "false", "no"}:
        return 0
    if any(w in s for w in NEG_WORDS):
        return 0
    if any(w in s for w in POS_WORDS):
        return 1
    return None


def metrics(y_true, pred, proba):
    p, r, f1, _ = precision_recall_fscore_support(
        y_true, pred, average="binary", pos_label=1, zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    out = {"precision": round(float(p), 4), "recall": round(float(r), 4), "f1": round(float(f1), 4)}
    out["roc_auc"] = out["pr_auc"] = None  # undefined when the test set has only one class
    if len(set(np.asarray(y_true))) == 2:
        out["roc_auc"] = round(float(roc_auc_score(y_true, proba)), 4)
        out["pr_auc"] = round(float(average_precision_score(y_true, proba)), 4)
    out["confusion_matrix"] = {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
    return out


def build_models():
    def tfidf():
        return TfidfVectorizer(preprocessor=clean_text, ngram_range=(1, 2), min_df=2,
                               max_df=0.95, sublinear_tf=True, max_features=200_000)
    return {
        "logistic_regression": Pipeline([("tfidf", tfidf()), ("clf", LogisticRegression(
            max_iter=1000, class_weight="balanced"))]),
        "naive_bayes": Pipeline([("tfidf", tfidf()), ("clf", MultinomialNB())]),
        "linear_svm": Pipeline([("tfidf", tfidf()), ("clf", CalibratedClassifierCV(
            LinearSVC(class_weight="balanced"), cv=3))]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--text-cols", help="comma-separated; joined in order (e.g. subject,body)")
    ap.add_argument("--label-col")
    ap.add_argument("--source-col", help="optional column naming each email's origin dataset")
    ap.add_argument("--holdout-source", help="train on every other source, test only on this one "
                    "(needs --source-col): a much harder, more realistic test")
    ap.add_argument("--jobs", type=int, default=2, help="parallel CV workers (lower if RAM is tight)")
    ap.add_argument("--inspect", action="store_true", help="print columns and labels, then exit")
    ap.add_argument("--out", default=str(ROOT / "ml" / "artifacts"))
    args = ap.parse_args()

    df = pd.read_csv(args.data, encoding_errors="replace", low_memory=False)
    label_col = args.label_col or pick(df.columns, LABEL_CANDIDATES, "label")
    text_cols = ([c.strip() for c in args.text_cols.split(",")] if args.text_cols
                 else [pick(df.columns, TEXT_CANDIDATES, "text")])

    print(f"Rows: {len(df)}  Columns: {list(df.columns)}")
    print(f"Label column: {label_col!r}  raw values:\n{df[label_col].value_counts(dropna=False).head(10)}")
    print(f"Text column(s): {text_cols}")
    if args.inspect:
        print(df.head(3).to_string(max_colwidth=80))
        return

    report = {"dataset": str(args.data), "label_col": label_col, "text_cols": text_cols}
    df["_y"] = df[label_col].map(to_binary)
    unmapped = int(df["_y"].isna().sum())
    df["_text"] = df[text_cols].fillna("").astype(str).agg("\n".join, axis=1)
    df["_clean"] = df["_text"].map(clean_text)
    report["rows_raw"] = len(df)
    report["rows_unmapped_label_dropped"] = unmapped
    df = df[df["_y"].notna() & (df["_clean"].str.len() >= 20)].copy()
    df["_y"] = df["_y"].astype(int)
    report["rows_after_empty_filter"] = len(df)

    # De-duplicate on cleaned text; drop texts that appear with conflicting labels.
    df["_key"] = df["_clean"].map(lambda s: hashlib.md5(s.encode("utf-8", "ignore")).hexdigest())
    conflict = df.groupby("_key")["_y"].nunique()
    conflict_keys = set(conflict[conflict > 1].index)
    df = df[~df["_key"].isin(conflict_keys)]
    before = len(df)
    df = df.drop_duplicates("_key")
    report["rows_conflicting_labels_dropped"] = len(conflict_keys)
    report["duplicates_removed"] = before - len(df)
    report["rows_final"] = len(df)
    report["class_counts"] = {"legitimate_0": int((df["_y"] == 0).sum()),
                              "phishing_1": int((df["_y"] == 1).sum())}
    print(json.dumps({k: v for k, v in report.items() if k.startswith(("rows", "dup", "class"))}, indent=2))
    if min(report["class_counts"].values()) < 50:
        sys.exit("Too few examples in one class after cleaning. Check the label mapping above.")

    X, y = df["_text"], df["_y"]
    if args.holdout_source:
        if not args.source_col or args.source_col not in df.columns:
            sys.exit("--holdout-source needs a valid --source-col")
        is_test = df[args.source_col].astype(str) == args.holdout_source
        if not is_test.any():
            sys.exit(f"No rows with {args.source_col} == {args.holdout_source!r} after cleaning. "
                     f"Available: {sorted(df[args.source_col].astype(str).unique())}")
        idx_test, idx_train = df.index[is_test], df.index[~is_test]
        report["split"] = f"source hold-out: tested only on {args.holdout_source!r}"
    else:
        idx_train, idx_test = train_test_split(df.index, test_size=0.2, stratify=y, random_state=SEED)
        report["split"] = "random stratified 80/20"
    print("Split:", report["split"])
    X_train, y_train, X_test, y_test = X[idx_train], y[idx_train], X[idx_test], y[idx_test]
    report["train_size"], report["test_size"] = len(idx_train), len(idx_test)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    models, cv_results, test_results, fitted = build_models(), {}, {}, {}
    for name, pipe in models.items():
        scores = cross_validate(pipe, X_train, y_train, cv=cv, n_jobs=args.jobs,
                                scoring=["precision", "recall", "f1"])
        cv_results[name] = {m: round(float(scores[f"test_{m}"].mean()), 4)
                            for m in ("precision", "recall", "f1")}
        pipe.fit(X_train, y_train)
        proba = pipe.predict_proba(X_test)[:, 1]
        test_results[name] = metrics(y_test, (proba >= 0.5).astype(int), proba)
        fitted[name] = pipe
        print(f"{name:20s} CV f1={cv_results[name]['f1']:.4f}  "
              f"TEST P={test_results[name]['precision']:.4f} R={test_results[name]['recall']:.4f} "
              f"F1={test_results[name]['f1']:.4f}")

    best = max(cv_results, key=lambda n: (cv_results[n]["f1"], cv_results[n]["recall"]))
    report.update(cv_results_train_only=cv_results, test_results=test_results, selected_model=best,
                  selection_rule="highest mean 5-fold CV F1 on the training set (test set not used to choose)")
    print(f"\nSelected by cross-validation: {best}")

    if args.source_col and args.source_col in df.columns:
        pred = pd.Series((fitted[best].predict_proba(X_test)[:, 1] >= 0.5).astype(int), index=idx_test)
        per_source = {}
        for src, grp in df.loc[idx_test].groupby(args.source_col):
            m = pred[grp.index]
            p, r, f1, _ = precision_recall_fscore_support(grp["_y"], m, average="binary",
                                                         pos_label=1, zero_division=0)
            per_source[str(src)] = {"n": len(grp), "phishing_in_group": int(grp["_y"].sum()),
                                    "precision": round(float(p), 4), "recall": round(float(r), 4),
                                    "f1": round(float(f1), 4),
                                    "accuracy": round(float((m == grp["_y"]).mean()), 4)}
        report["per_source_test_results"] = per_source

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(fitted[best], out / "model.joblib")
    report["environment"] = {"python": platform.python_version(), "sklearn": sklearn.__version__,
                             "trained_at": datetime.now(timezone.utc).isoformat()}
    (out / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {out / 'model.joblib'} and {out / 'metrics.json'}")


if __name__ == "__main__":
    main()
