# NetSentry — GitHub Portfolio Release Checklist

> **Publication Status:** **NOT PUBLISHED.** No Git staging, commit, remote creation, or push has been performed.

---

## 1. Suggested Repository Identity

- **Repository Name:** `NetSentry`
- **Tagline:** Metadata-only Windows network intrusion detection, flow tracking, and SOC triage dashboard.
- **Suggested GitHub Description:**
  `Local, metadata-only network intrusion detection system (IDS) and traffic monitor using Scapy/Npcap, SQLite WAL, Flask, and a React + Tailwind SOC dashboard.`
- **Suggested Repository Topics:**
  `network-security`, `intrusion-detection`, `packet-analysis`, `scapy`, `npcap`, `python`, `flask`, `sqlite`, `react`, `tailwindcss`, `cybersecurity`, `portfolio-project`

---

## 2. Recommended README Landing-Page Structure

The root [README.md](../README.md) is structured to communicate quickly to recruiters and interviewers:
1. Project title, purpose, and **Suspicious Indicator** disclaimer.
2. Core capabilities (metadata-only capture, 5-tuple flow tracking, 5 sliding-window rules, allowlist/cooldown suppression, incident correlation, SQLite WAL persistence, React SOC dashboard, offline PCAP/JSONL replay).
3. Architecture & data flow diagram.
4. Technology stack (backend & frontend).
5. Windows 11 installation, `--doctor` diagnostics, and startup commands.
6. CLI usage (`--serve`, `--doctor`, `--replay`, `--replay-jsonl`, `--benchmark`, `--evaluate-manifest`, `--db-*`, `--export-*`).
7. REST API summary, Privacy boundaries, Persistence & Retention, and Project Structure.
8. Documentation links, test/build commands, and honest limitations.

---

## 3. Documentation Links

- [System Architecture](ARCHITECTURE.md)
- [REST API Reference](API.md)
- [Live Demo Guide](DEMO_GUIDE.md)
- [Interview & Technical Explanation Guide](INTERVIEW_GUIDE.md)
- [ML Evaluation Report](ML_EVALUATION.md)
- [Testing & Live Smoke-Test Guide](TESTING.md)

---

## 4. Recommended Genuine Screenshots & Privacy Precautions

Capture real screenshots manually on your local machine after running the verified demo flow in [DEMO_GUIDE.md](DEMO_GUIDE.md):
1. **Overview while monitoring** (`/`) — showing `API Connected`, `Monitoring: running`, live KPIs, traffic chart, and recent Suspicious Indicators.
2. **Live Traffic with protocol distribution** (`/live-traffic`) — showing `TCP`/`UDP`/`ICMP`/`OTHER` protocol breakdown and volume trend.
3. **System Status while monitoring** (`/status`) — showing `Capture Thread: Alive`, `Consumer Worker: Running`, queue depth/watermark, `SQLite Persistence: Healthy`, and `ML Detector: Disabled by Default`.
4. **Threat Alerts with real evidence** (`/alerts`) — showing an open alert drawer with supporting metadata evidence, analyst feedback panel, and `periodic_size_context` (if `RULE_BEACONING` is triggered).

**Screenshot privacy precautions:**
- Do not include public IP addresses you do not own, personal hostnames, or sensitive local paths in public screenshots.
- Prefer loopback (`127.0.0.1`) or masked/cropped captures of your local adapter GUID (`\Device\NPF_{...}`) if sharing publicly.

---

## 5. Required Artifact Exclusions (Before Staging/Pushing)

Verify these remain excluded (via `.gitignore`) and are never force-added:
- `data/netsentry.db`, `data/netsentry.db-wal`, `data/netsentry.db-shm` (local SQLite runtime database)
- `data/corpus/` and `data/corpus/local/` (local M20 metadata recordings, activity logs, and annotations)
- `*.pcap`, `*.pcapng`, `*.manifest.json`, `manifests/` (local packet captures and session manifests)
- `frontend/dist/` and `frontend/node_modules/` (generated build artifacts and npm dependencies)
- `.venv/` and `__pycache__/` (local Python environment and bytecode)
- `.env*` files or any local credentials

*Note on `models/netsentry_ml_v1.joblib`:* Currently tracked as the frozen, disabled-by-default v1 UNSW-NB15 benchmark bundle. Decide before publishing whether to keep it tracked for offline evaluation reproducibility or remove it from Git history/tracking.

---

## 6. Manual Steps for Preparing a Public Repository

1. Review `git status --short` and `git ls-files` to confirm no local recordings (`data/corpus/`), `.db` files, `.pcap` files, or secrets are included.
2. Decide on a software **License** (explicit user authorization is required before adding a `LICENSE` file; licensing is currently unspecified in `README.md`).
3. Create an empty repository on GitHub (do not auto-initialize with a conflicting README if pushing existing history).
4. Stage, commit, add the remote, and push manually:

```powershell
# 1. Inspect what will be staged
git status --short

# 2. Stage only intended source, test, and documentation files (never data/corpus/)
git add .gitignore README.md main.py requirements.txt docs/ frontend/ netsentry/ tests/

# 3. Review staged changes before committing
git diff --cached --stat

# 4. Commit locally
git commit -m "Initial portfolio release: NetSentry metadata-only IDS and SOC dashboard"

# 5. Add remote and push (replace <YOUR_GITHUB_URL> with your repository URL)
git remote add origin <YOUR_GITHUB_URL>
git branch -M main
git push -u origin main
```

---

## 7. Explicit Non-Publication Confirmation

- No `git add`, `git commit`, `git remote`, or `git push` was executed while creating this checklist.
- Repository URLs, badges, screenshots, and release claims are intentionally omitted until you publish manually.
