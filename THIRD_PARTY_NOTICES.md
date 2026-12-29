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

### Python Dependencies (`requirements.txt` and Bundled Windows Runtime)

- **`scapy==2.8.0`** declares **`GPL-2.0-only`**. It is installed via `requirements.txt` and bundled into Windows binary distributions.
- **`waitress==3.0.2`** declares **Zope Public License (`ZPL-2.1`)** (`Copyright (c) Zope Foundation and Contributors`). In binary distributions, ZPL-2.1 requires retaining the copyright notice, license text, and warranty disclaimer (`AS IS`, without warranties of any kind).
- All other Python dependencies are installed through `pip` via `requirements.txt`, are not vendored into this source repository, and retain their respective licenses when bundled into Windows binary distributions (`_internal/`):

| Package | Version | Declared License / Source | Bundled in Windows EXE |
| :--- | :--- | :--- | :--- |
| `scapy` | `2.8.0` | `GPL-2.0-only` | Yes |
| `Flask` | `3.1.3` | `BSD-3-Clause` (`flask-3.1.3.dist-info/LICENSE.txt`) | Yes |
| `waitress` | `3.0.2` | `ZPL-2.1` (`waitress-3.0.2.dist-info/LICENSE.txt`) | Yes |
| `Werkzeug` | `3.1.9` | `BSD-3-Clause` (`werkzeug-3.1.9.dist-info/LICENSE.txt`) | Yes |
| `click` | `8.5.1` | `BSD-3-Clause` (`click-8.5.1.dist-info/LICENSE.txt`) | Yes |
| `itsdangerous` | `2.2.0` | Pallets BSD-3-Clause (`itsdangerous-2.2.0.dist-info/LICENSE.txt`) | Yes |
| `Jinja2` | `3.1.6` | `BSD-3-Clause` | Yes |
| `MarkupSafe` | `3.0.4` | `BSD-3-Clause` (`markupsafe-3.0.4.dist-info/LICENSE.txt`) | Yes |
| `numpy` | `2.5.5` | `BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0` | No (dev/ML only; excluded from Windows EXE) |
| `pandas` | `3.1.2` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `scipy` | `1.18.1` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `scikit-learn` | `1.9.1` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `joblib` | `1.6.0` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `threadpoolctl` | `3.8.0` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `matplotlib` | `3.11.2` | Matplotlib License 1.3.0+ (PSF-based) | No (dev/ML only; excluded from Windows EXE) |
| `contourpy` | `1.4.0` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `kiwisolver` | `1.5.1` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `cycler` | `0.12.1` | `BSD-3-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `fonttools` | `4.69.1` | `MIT` | No (dev/ML only; excluded from Windows EXE) |
| `pillow` | `13.0.0` | `MIT-CMU` | No (dev/ML only; excluded from Windows EXE) |
| `pyparsing` | `3.3.3` | `MIT` | No (dev/ML only; excluded from Windows EXE) |
| `python-dateutil` | `4.0.0` | `BSD-3-Clause` / `Apache-2.0` | No (dev/ML only; excluded from Windows EXE) |
| `packaging` | `26.4` | `Apache-2.0 OR BSD-2-Clause` | No (dev/ML only; excluded from Windows EXE) |
| `tzdata` | `2026.6` | `Apache-2.0` | No (dev/ML only; excluded from Windows EXE) |
| `setuptools` | `84.2.1` | `MIT` | No (dev/ML only; excluded from Windows EXE) |
| `blinker` | `1.9.0` | `MIT` (`Copyright 2010 Jason Kirtland`, `blinker-1.9.0.dist-info/LICENSE.txt`) | Yes |

#### Blinker MIT License Notice (`blinker==1.9.0`)

```text
Copyright 2010 Jason Kirtland

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be included
in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

---

## 4. Windows Packaging Tools & Runtime DLLs

- **Python 3.13 Runtime (`python313.dll`, stdlib, `sqlite3.dll`, `libcrypto-3.dll`, `libssl-3.dll`, `libffi-8.dll`):** Bundled by PyInstaller; governed by PSF-2.0, Public Domain (SQLite), Apache-2.0 (OpenSSL 3), and MIT (`libffi`).
- **Microsoft Visual C++ v14 x64 Runtime & Windows Universal CRT (External Prerequisite — Not Bundled):** `NetSentry.spec` excludes app-local copies of `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`, `MSVCP140.dll`, `VCOMP140.DLL`, `ucrtbase.dll`, and `api-ms-win-*`. Supported Windows 10/11 systems supply the Universal CRT as an OS component, and users must install the official Microsoft Visual C++ v14 x64 Redistributable (`https://aka.ms/vc14/vc_redist.x64.exe`) separately if not already present.
- **PyInstaller (`6.22.3`, build-time only via `packaging/windows/requirements-build.txt`):** Licensed under `GPLv2-or-later` with a special bootloader exception permitting use of PyInstaller to build and distribute programs under other licenses (PyInstaller does not automatically force generated executables to be GPL, though NetSentry's own application code is `GPL-2.0-only`).
- **Inno Setup (`7.1.1`, installer compiler):** Used to compile `packaging/windows/NetSentry.iss`. The installed compiler reports **`Non-commercial use only`**. Commercial redistribution is **not cleared** and requires a separate commercial Inno Setup license and legal review.
- **GPL-2.0-only Source Correspondence:** Windows binary releases (`NetSentry-1.0.0-win64-setup.exe` and `NetSentry-1.0.0-win64-portable.zip`) are built from the corresponding tagged GitHub source commit (`main.py`, `netsentry/`, `frontend/`, `requirements.txt`, `packaging/windows/`, `tests/`, and notices).

---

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
