# Third-Party Notices

## 1. Scope of NetSentry's Root License

NetSentry's original application source code in this repository is offered under the **GNU General Public License v2.0 only (`GPL-2.0-only`)** (`Copyright (C) 2026 Aditya Kumar Jaiswal`), as a conservative distribution choice, subject to the exceptions below for separately licensed third-party materials.

---

## 2. Separately Licensed In-Repository Skill (Excluded from Root `LICENSE`)

- **Directory:** `.agents/skills/unslop/`
- **Original Work:** `unslop` skill by Damir Sokolovsky (`https://github.com/heydamir/unslop`, commit `86c7e48a902b3ebab404a79489efdf16ae068773`)
- **License:** **Creative Commons Attribution 4.0 International (`CC BY 4.0`)** (`https://creativecommons.org/licenses/by/4.0/`)
- **Scope:** The copied `.agents/skills/unslop/` directory is separately licensed under `CC BY 4.0` and is **excluded from the scope of NetSentry's root `GPL-2.0-only` `LICENSE`**. Its upstream `.agents/skills/unslop/LICENSE` and `.agents/skills/unslop/ATTRIBUTION.md` files are preserved intact.

---

## 3. External Dependencies (Installed via Package Managers)

### Python Dependencies (`requirements.txt`)

- **`scapy==2.8.0`** declares **`GPL-2.0-only`**. It is installed via `requirements.txt` and is not copied into this repository.
- All other Python dependencies are installed through `pip` via `requirements.txt`, are not vendored into this repository, and retain their own respective licenses:

| Package | Version | Declared License |
| :--- | :--- | :--- |
| `scapy` | `2.8.0` | `GPL-2.0-only` |
| `Flask` | `3.1.3` | `BSD-3-Clause` |
| `pandas` | `3.1.2` | `BSD-3-Clause` |
| `numpy` | `2.5.5` | `BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0` |
| `scikit-learn` | `1.9.1` | `BSD-3-Clause` |
| `matplotlib` | `3.11.2` | PSF / Matplotlib License (1.3.0 and later) |
| `joblib` | `1.6.0` | `BSD-3-Clause` |

### Frontend Dependencies (`frontend/package.json` / `frontend/package-lock.json`)

Frontend packages are installed via `npm` (`package-lock.json`), are not vendored into this source distribution, and retain their own respective licenses:

| Package | Resolved Version | Declared License |
| :--- | :--- | :--- |
| `lucide-react` | `0.511.0` | `ISC` |
| `react` | `19.3.1` | `MIT` |
| `react-dom` | `19.3.1` | `MIT` |
| `react-markdown` | `10.1.0` | `MIT` |
| `react-router-dom` | `7.18.7` | `MIT` |
| `recharts` | `2.15.4` | `MIT` |
| `remark-gfm` | `4.0.1` | `MIT` |
| `@tailwindcss/vite` | `4.3.5` | `MIT` |
| `@vitejs/plugin-react` | `4.7.0` | `MIT` |
| `tailwindcss` | `4.3.5` | `MIT` |
| `vite` | `6.4.6` | `MIT` |
