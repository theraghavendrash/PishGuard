# PishGuard — Think before you trust.

**AI-assisted phishing email analyzer.** Paste a suspicious email or upload an `.eml` file and PishGuard returns a
0–100 risk score, a Safe / Suspicious / Dangerous verdict, and — most importantly — **why**: every indicator comes
with an explanation and the evidence that triggered it.

> College project (M43 – Phishing Email Analyzer), B.Tech CSE (AI & ML), REVA University.
> PishGuard never claims an email is guaranteed safe. It reports indicators and uncertainty.

## What it checks

| Area | Examples |
|---|---|
| Language | urgency, threats, credential requests, prize/money lures, generic greetings |
| Sender | look-alike domains (e.g. `paypa1-…`), display-name impersonation, Reply-To / Return-Path mismatch |
| Authentication headers (`.eml`) | SPF / DKIM / DMARC failures |
| Links | raw-IP hosts, shorteners, punycode, link text that differs from the real destination |
| Attachments (`.eml`) | risky or disguised file types (names only — attachments are never opened) |
| ML text signal | TF-IDF + linear model estimating how much the wording resembles spam/phishing/fraud |

The ML signal can only **add** risk (capped at 25 points) and the app falls back to rules only if the model file is missing.

## Tech stack

React · TypeScript · Vite · Tailwind CSS · FastAPI · Pydantic · scikit-learn · pandas

## Run it locally

Requirements: Python 3.11+, Node.js 18+.

```bash
# 1) backend (from the project root)
python -m venv .venv
.venv\Scripts\activate            # Windows   (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
cd backend
uvicorn app.main:app --reload --port 8001
# API docs: http://127.0.0.1:8001/docs   health: /health

# 2) frontend (second terminal)
cd frontend
npm install
npm run dev                        # http://localhost:3000  (proxies /api to the backend)
```

Try the sample emails in `docs/samples/` with **Upload .eml**.

## Train the ML model (optional)

Datasets are **not** included in this repository. Download the *Phishing Email Dataset* (Naser Abdullah Alam, Kaggle),
check its licence, and unzip it into `datasets/`. Then, from the project root:

```bash
python ml/merge_sources.py
python ml/train.py --data datasets/merged.csv --text-cols text --label-col label --source-col source
# harder test: train on other sources, test on one unseen source
python ml/train.py --data datasets/merged.csv --text-cols text --label-col label --source-col source \
    --holdout-source ceas08 --out ml/artifacts_holdout_ceas08
```

The pipeline removes duplicates before splitting, fits TF-IDF only on training data, chooses the model by
cross-validation on the training set, and uses the test set once for reporting.

## Results so far (honest summary)

Random 80/20 split on 77,261 cleaned emails from six classic corpora (Enron, Ling, CEAS-08, Nazario, Nigerian Fraud,
SpamAssassin). The positive class is *spam / phishing / fraud* combined.

| Model | CV F1 | Test precision | Test recall | Test F1 |
|---|---|---|---|---|
| Logistic Regression | 0.9854 | 0.9825 | 0.9895 | 0.9860 |
| Naive Bayes | 0.9788 | 0.9859 | 0.9723 | 0.9790 |
| **Linear SVM (selected)** | **0.9912** | **0.9894** | **0.9937** | **0.9915** |

**These numbers are not a claim about modern phishing.** A random split mixes all sources into train and test, the
corpora are mostly early-2000s email, and the model can partly learn *which source* an email came from. Source
hold-out and modern-data evaluation are in progress (see roadmap).

## Limitations

- Rule and ML checks can miss new or carefully written attacks, and can flag legitimate mail. Treat results as guidance.
- The ML model reads wording only; it cannot see sender infrastructure.
- No live domain-reputation lookups yet; sender addresses can be forged, so SPF/DKIM/DMARC results matter most.

## Roadmap

- [ ] Evaluate on modern phishing (e.g. Phishing Pot) and modern legitimate email; time-based split
- [ ] Domain / URL intelligence (reputation feeds, domain age)
- [ ] Analysis history and PDF reports
- [ ] Automated tests and CI
- [ ] Deployment

## Project structure

```
backend/app/   FastAPI app: main, analyzer (rules + score), eml (safe .eml parsing), ml_model, schemas, textclean
frontend/      React + Vite UI
ml/            merge_sources.py, train.py  (artifacts/ holds metrics.json; the model file is git-ignored)
docs/samples/  harmless demo emails (reserved example domains only)
```

## Credits

Datasets: Enron, Ling-Spam, CEAS 2008, Nazario phishing corpus, Nigerian Fraud, SpamAssassin, as compiled in the
Kaggle *Phishing Email Dataset* by Naser Abdullah Alam. Respect each dataset's licence and terms.
