# NetSentry — Public GitHub Release Manifest

> **Historical Candidate Status (Pre-Publication Snapshot):** **CANDIDATE LICENSED (`GPL-2.0-only`) — NOT YET PUBLISHED.** Root `LICENSE` (`GPL-2.0-only`) and `THIRD_PARTY_NOTICES.md` have been applied to this sanitized candidate. No `git init`, `git add`, `git commit`, `git remote`, or `git push` has been performed.
>
> **Current Public Repository Status:** Published to `https://github.com/LuciferAKJ/NetSentry` on branch `main` at commit `fbf1a9e03c5daafacd1bcaa7a7322dd6bfaf4e80` (with GitHub Actions CI configured and passing on that commit). The original development repository remains separate.

---

## 1. Publish (Include in Public Repository)

### Required Application Source
- `main.py`
- `netsentry/capture/` (`__init__.py`, `packet_sniffer.py`, `activity_log.py`, `metadata_recorder.py`, `metadata_schema.py`)
- `netsentry/dashboard/` (`__init__.py`, `app.py`, `monitoring_controller.py`, `routes.py`, `serializers.py`)
- `netsentry/detection/` (`__init__.py`, `alert_manager.py`, `correlation.py`, `rule_engine.py`, `rules.py`, `suppression.py`)
- `netsentry/evaluation/` (`__init__.py`, `annotation_workflow.py`, `benchmark.py`, `flow_annotations.py`, `m16_ground_truth.py`, `replay.py`, `scenarios.py`, `session_eval.py`)
- `netsentry/features/` (`__init__.py`, `feature_extractor.py`, `flow_tracker.py`, `host_baseline.py`, `periodic_context.py`, `traffic_analyzer.py`, `traffic_statistics.py`)
- `netsentry/ml/` (`__init__.py`, `dataset_loader.py`, `evaluator.py`, `ml_detector.py`, `train.py`, `v2_experiment.py`)
- `netsentry/storage/` (`__init__.py`, `alert_repository.py`, `database.py`, `flow_repository.py`, `incident_repository.py`, `maintenance.py`, `retention.py`, `session_repository.py`)
- `netsentry/utils/` (`__init__.py`, `doctor.py`)
- `frontend/src/` (all pages, components, `services/api.js`, `utils/formatters.js`, `utils/contractHelpers.js`, `utils/snapshotCache.js`), `frontend/public/`, `frontend/index.html`

### Required Tests & Reproducibility Infrastructure
- `tests/` (all `test_*.py` modules, including unit, integration, API, queue, replay, M14 benchmark, M16 ground-truth, and M23/M25 maintenance/`--doctor` tests)
- `frontend/tests/contract.test.mjs`
- `data/corpus/templates/` (`m17_activity_log.template.json`, `m17_calibration_corpus.templates.json`, `m17_evaluation_corpus.templates.json`)
- `reports/stage2_evaluation_summary.json`, `reports/randomforestclassifier_confusion_matrix.png`, `reports/randomforestclassifier_curves.png`

### Setup, Dependencies & Public Documentation
- `.gitignore`, `requirements.txt`, `frontend/package.json`, `frontend/package-lock.json`, `frontend/vite.config.js`
- `README.md`
- `docs/`: `API.md`, `ARCHITECTURE.md`, `DEMO_GUIDE.md`, `INTERVIEW_GUIDE.md`, `M16_ALERT_QUALITY_AUDIT.md`, `M17_3_CAPTURE_AND_TRIAGE_PROTOCOL.md`, `ML_EVALUATION.md`, `PORTFOLIO_RELEASE_CHECKLIST.md`, `PROJECT_STATUS.md`, `PUBLIC_RELEASE_MANIFEST.md`, `ROADMAP_M21_M25.md`, `TESTING.md`
- `.agents/skills/unslop/` (preserving `LICENSE` and `ATTRIBUTION.md` for Damir Sokolovsky, commit `86c7e48a902b3ebab404a79489efdf16ae068773`, CC BY 4.0)

---

## 2. Exclude (Do Not Publish)

- **Frozen ML Model Bundle (currently tracked):** `models/netsentry_ml_v1.joblib` (`3,804,625` bytes) — preserve locally on disk, but exclude from the public GitHub release (`git rm --cached models/netsentry_ml_v1.joblib` during manual release preparation) because UNSW-NB15 binary-weight redistribution rights are not established in-repo and production ML is disabled by default.
- **Local Databases:** `data/netsentry.db`, `data/netsentry.db-wal`, `data/netsentry.db-shm`, `*.db*`, `*.sqlite*`
- **Private Corpus Sessions & Recordings:** `data/corpus/local/`, `*.jsonl.part`, `*.activity_log.json`
- **Raw Datasets & PCAPs:** `data/raw/*.csv`, `data/raw/*.pcapng`, `data/raw/*.manifest.json`, `datafile.pcapng`, `*.pcap`, `*.pcapng`, `*.manifest.json`, `manifests/`
- **Local Evaluation Outputs:** `reports/benign_*.json`, `reports/replay_report.json`, `reports/m17/`, `reports/m20/`
- **Credentials, Environment & Build Output:** `.env*`, `.venv/`, `.vscode/`, `__pycache__/`, `frontend/node_modules/`, `frontend/dist/`, `*.tmp`, `*.bak`, `*.orig`, `*.log`

---

## 3. Licensing & Publication Decisions Recorded

1. **Root Project License Selected:** **`GPL-2.0-only`** (`Copyright (C) 2026 Aditya Kumar Jaiswal`), applied in `LICENSE` as a conservative distribution choice for NetSentry's original application source code.
2. **Third-Party & Unslop Scope:** External Python (`scapy==2.8.0` is `GPL-2.0-only`) and frontend dependencies retain their own licenses via package managers, and `.agents/skills/unslop/` remains independently licensed under **`CC BY 4.0`** (excluded from root `LICENSE`; see `THIRD_PARTY_NOTICES.md`).
3. **ML Model Exclusion:** `models/netsentry_ml_v1.joblib` remains **excluded** from this public source distribution and ignored in `.gitignore` (while `models/.gitkeep` remains eligible). No claim of legal clearance is made for the excluded model artifact.
4. **Source Distribution:** This candidate is a **source-only distribution**, distinct from a prebuilt application or pre-trained model redistribution.
5. **Optional Public Screenshots:** Capture genuine local screenshots following [PORTFOLIO_RELEASE_CHECKLIST.md](PORTFOLIO_RELEASE_CHECKLIST.md) with public IPs/adapter GUIDs masked or cropped.

---

## 4. Recommended Metadata & Manual Publication Sequence

- **Description:** `Local, metadata-only network intrusion detection system (IDS) and traffic monitor using Scapy/Npcap, SQLite WAL, Flask, and a React + Tailwind SOC dashboard.`
- **Topics:** `network-security`, `intrusion-detection`, `packet-analysis`, `scapy`, `npcap`, `python`, `flask`, `sqlite`, `react`, `tailwindcss`, `cybersecurity`, `portfolio-project`

```powershell
# 1. Exclude frozen ML bundle from Git tracking while preserving the local file
git rm --cached models/netsentry_ml_v1.joblib

# 2. Optional: create your chosen root LICENSE file (MIT or GPL-2.0-only)

# 3. Stage only intended public files (never data/corpus/local or .db)
git add .gitignore README.md main.py requirements.txt .agents/skills/unslop/ data/corpus/templates/ docs/ frontend/ netsentry/ tests/

# 4. Verify staged files before committing
git diff --cached --stat

# 5. Commit and push manually when ready
git commit -m "Initial portfolio release: NetSentry metadata-only IDS and SOC dashboard"
git remote add origin <YOUR_GITHUB_URL>
git branch -M main
git push -u origin main
```

---

## Publication Blockers (Candidate Preview Notice)

- **Not yet published:** This preview is a sanitized staging copy only (`git init`/`commit`/`push` have not been run).
- **UNSW-NB15 model redistribution unapproved:** `models/netsentry_ml_v1.joblib` is excluded from this candidate and ignored in `.gitignore`; no claim of legal clearance is made for the excluded model.
- **Unslop CC BY 4.0 attribution:** `.agents/skills/unslop/LICENSE` and `ATTRIBUTION.md` must remain intact.

---

## 5. Candidate Build & Validation Evidence (R3-B / R3-C)

Validated in `NetSentry-Public-Preview` prior to removing generated build/cache directories:

- **`npm --prefix frontend ci`:** Succeeded (`added 222 packages, and audited 229 packages`, `0 vulnerabilities`).
- **`npm --prefix frontend test`:** `7/7` contract tests passed (`678.0083ms`).
- **`npm --prefix frontend run build`:** Succeeded in `1m 20s` (`vite v6.4.6`, `2332` modules).
- **`python -m unittest discover -s tests -q`:** `476` tests ran in `179.996s`, `OK (skipped=1)`. The single skip is `tests.test_e2e_system.TestEndToEndSystem.test_trained_official_bundle_loads_if_present` (`'Trained model bundle not present in models/.'`), which is expected because `models/netsentry_ml_v1.joblib` is intentionally omitted from this source-only public preview.
- **`python -m compileall -q netsentry tests main.py`:** Passed (exit `0`).
- **Post-build cleanup (R3-C):** Removed candidate-generated `frontend/node_modules/`, `frontend/dist/`, `__pycache__/`, `.pyc`/`.pyo`, and test-generated `data/netsentry.db*` so the candidate remains a clean source-only package.
