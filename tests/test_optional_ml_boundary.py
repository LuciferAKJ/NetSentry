"""Tests for the optional ML dependency boundary (R17-G)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestOptionalMlBoundary(unittest.TestCase):
    """Verify core NetSentry runs cleanly without importing or requiring sklearn."""

    def test_create_app_does_not_import_ml_stack(self) -> None:
        script = (
            "import json, sys, tempfile\n"
            "from pathlib import Path\n"
            "from netsentry.dashboard.app import create_app\n"
            "from netsentry.dashboard.server import serve_application\n"
            "with tempfile.TemporaryDirectory() as tmp:\n"
            "    app = create_app(db_path=Path(tmp) / 't.db')\n"
            "    status = app.test_client().get('/api/status').get_json()\n"
            "loaded = [m for m in ('sklearn','scipy','pandas','matplotlib','numpy','joblib') if m in sys.modules]\n"
            "print(json.dumps({'loaded': loaded, 'ml_enabled': status.get('ml_enabled')}))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["loaded"], [])
        self.assertFalse(payload["ml_enabled"])

    def test_core_app_and_rules_work_when_ml_packages_blocked(self) -> None:
        script = (
            "import importlib.abc, json, sys, tempfile\n"
            "from pathlib import Path\n"
            "BLOCKED = {'sklearn', 'scipy', 'pandas', 'matplotlib', 'numpy', 'joblib'}\n"
            "class _Blocker(importlib.abc.MetaPathFinder):\n"
            "    def find_spec(self, fullname, path=None, target=None):\n"
            "        if fullname.split('.')[0] in BLOCKED:\n"
            "            raise ModuleNotFoundError(f'Blocked optional ML package: {fullname}')\n"
            "sys.meta_path.insert(0, _Blocker())\n"
            "from netsentry.dashboard.app import create_app\n"
            "from netsentry.detection.rule_engine import RuleEngine\n"
            "from netsentry.ml.ml_detector import MLDetector\n"
            "with tempfile.TemporaryDirectory() as tmp:\n"
            "    app = create_app(db_path=Path(tmp) / 'core.db')\n"
            "    client = app.test_client()\n"
            "    health = client.get('/api/health').status_code\n"
            "    eng = RuleEngine(ml_enabled=False)\n"
            "    det = MLDetector(bundle_path=Path(tmp) / 'missing.joblib')\n"
            "    print(json.dumps({\n"
            "        'health': health,\n"
            "        'det_avail': det.is_available,\n"
            "        'det_err': det.load_error or '',\n"
            "        'rules': len(eng.rules),\n"
            "    }))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["health"], 200)
        self.assertFalse(payload["det_avail"])
        self.assertIn("not installed", payload["det_err"])
        self.assertGreaterEqual(payload["rules"], 5)

    def test_main_entrypoint_imports_without_ml_packages(self) -> None:
        script = (
            "import importlib.abc, json, sys\n"
            "BLOCKED = {'numpy', 'pandas', 'sklearn', 'scipy', 'joblib'}\n"
            "attempted = []\n"
            "class _RecordingBlocker(importlib.abc.MetaPathFinder):\n"
            "    def find_spec(self, fullname, path=None, target=None):\n"
            "        root = fullname.split('.')[0]\n"
            "        if root in BLOCKED:\n"
            "            attempted.append(fullname)\n"
            "            raise ModuleNotFoundError(f'Blocked optional ML package: {fullname}')\n"
            "sys.meta_path.insert(0, _RecordingBlocker())\n"
            "import main\n"
            "loaded = [m for m in sorted(BLOCKED) if m in sys.modules]\n"
            "print(json.dumps({'attempted': attempted, 'loaded': loaded, 'has_main': hasattr(main, 'main')}))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Subprocess failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(payload["has_main"])
        self.assertEqual(payload["attempted"], [])
        self.assertEqual(payload["loaded"], [])


if __name__ == "__main__":
    unittest.main()
