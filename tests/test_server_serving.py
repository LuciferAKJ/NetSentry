"""Tests for Flask production static/SPA serving, Waitress serving, and shutdown lifecycle."""

from __future__ import annotations

import builtins
import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import main as cli_main
from netsentry.dashboard.app import create_app
from netsentry.dashboard.server import ServerLifecycle, serve_application
from netsentry.utils.app_paths import resolve_frontend_dist_dir


class TestFrontendStaticAndSpaServing(unittest.TestCase):
    """Verify built React SPA serving, asset 404s, API isolation, and traversal safety."""

    def test_serves_index_assets_and_spa_deep_links_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "secret.txt"
            secret.write_text("TOP_SECRET_OUTSIDE_DIST", encoding="utf-8")

            dist = root / "dist"
            (dist / "assets").mkdir(parents=True)
            (dist / "index.html").write_text("<html><body>NetSentry SPA</body></html>", encoding="utf-8")
            (dist / "favicon.svg").write_text("<svg>icon</svg>", encoding="utf-8")
            (dist / "assets" / "app-123.js").write_text("console.log('netsentry');", encoding="utf-8")

            db_path = root / "test.db"
            app = create_app(config={"DB_PATH": str(db_path), "FRONTEND_DIST_DIR": str(dist)})
            client = app.test_client()

            # Root serves index.html
            r_root = client.get("/")
            self.assertEqual(r_root.status_code, 200)
            self.assertIn(b"NetSentry SPA", r_root.data)
            r_root.close()

            # Generated JS & static asset served
            r_js = client.get("/assets/app-123.js")
            self.assertEqual(r_js.status_code, 200)
            self.assertIn(b"console.log('netsentry')", r_js.data)
            r_js.close()

            r_fav = client.get("/favicon.svg")
            self.assertEqual(r_fav.status_code, 200)
            self.assertIn(b"<svg>icon</svg>", r_fav.data)
            r_fav.close()

            # React Router deep links return SPA index.html
            for spa_path in ("/alerts", "/live-traffic", "/docs/api", "/docs/API.md"):
                r_spa = client.get(spa_path)
                self.assertEqual(r_spa.status_code, 200, spa_path)
                self.assertIn(b"NetSentry SPA", r_spa.data, spa_path)
                r_spa.close()

            # Missing assets return 404 (not SPA index)
            for missing in ("/assets/missing.js", "/missing.css", "/robots.txt"):
                r_miss = client.get(missing)
                self.assertEqual(r_miss.status_code, 404, missing)
                r_miss.close()

            # Unknown /api/... routes stay JSON API 404s
            r_api = client.get("/api/does-not-exist")
            self.assertEqual(r_api.status_code, 404)
            self.assertEqual(r_api.get_json()["error"]["code"], "NOT_FOUND")
            r_api.close()

            # Path traversal attempts cannot escape dist/
            for bad in ("/../secret.txt", "/assets/../../secret.txt", "/..%2fsecret.txt"):
                r_bad = client.get(bad)
                self.assertEqual(r_bad.status_code, 404, bad)
                self.assertNotIn(b"TOP_SECRET_OUTSIDE_DIST", r_bad.data)
                r_bad.close()

            # Live API still works
            r_health = client.get("/api/health")
            self.assertEqual(r_health.status_code, 200)
            self.assertTrue(r_health.get_json()["success"])
            r_health.close()

    def test_missing_dist_keeps_api_usable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_dist = root / "nonexistent_dist"
            app = create_app(
                config={"DB_PATH": str(root / "api.db"), "FRONTEND_DIST_DIR": str(missing_dist)}
            )
            client = app.test_client()

            r_health = client.get("/api/health")
            self.assertEqual(r_health.status_code, 200)
            self.assertTrue(r_health.get_json()["success"])
            r_health.close()

            r_root = client.get("/")
            self.assertEqual(r_root.status_code, 404)
            r_root.close()

    def test_resolve_frontend_dist_dir_frozen_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env_dist = base / "env_dist"
            meipass = base / "_MEI123"
            self.assertEqual(
                resolve_frontend_dist_dir(env={"NETSENTRY_FRONTEND_DIST": str(env_dist)}),
                env_dist.resolve(),
            )
            self.assertEqual(
                resolve_frontend_dist_dir(env={}, frozen=True, meipass=meipass),
                (meipass / "frontend" / "dist").resolve(),
            )


class TestWaitressAndLifecycle(unittest.TestCase):
    """Verify Waitress loopback serving, CLI wiring, and idempotent shutdown."""

    def test_serve_application_uses_waitress_and_rejects_non_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(
                config={"DB_PATH": str(Path(tmp) / "srv.db"), "FRONTEND_DIST_DIR": str(Path(tmp) / "dist")}
            )
            called: dict[str, object] = {}

            def fake_serve(target_app, **kwargs):
                called["app"] = target_app
                called["kwargs"] = kwargs

            with redirect_stdout(io.StringIO()):
                serve_application(app, port=5055, serve_fn=fake_serve)

            self.assertIs(called["app"], app)
            self.assertEqual(called["kwargs"]["host"], "127.0.0.1")
            self.assertEqual(called["kwargs"]["port"], 5055)

            with self.assertRaises(ValueError):
                serve_application(app, host="0.0.0.0", port=5000, serve_fn=fake_serve)

    def test_cli_serve_invokes_waitress_and_handles_missing_waitress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli_srv.db"
            with patch("main.serve_application") as mock_serve:
                with redirect_stdout(io.StringIO()):
                    rc = cli_main.main(["--serve", "--port", "5055", "--db-path", str(db_path)])
                self.assertEqual(rc, 0)
                mock_serve.assert_called_once()
                _, kwargs = mock_serve.call_args
                self.assertEqual(kwargs["host"], "127.0.0.1")
                self.assertEqual(kwargs["port"], 5055)

            # Simulate waitress missing
            app = create_app(config={"DB_PATH": str(db_path)})
            real_import = builtins.__import__

            def no_waitress(name, *args, **kwargs):
                if name == "waitress":
                    raise ImportError("No module named 'waitress'")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=no_waitress):
                with self.assertRaises(RuntimeError) as ctx:
                    serve_application(app, port=5000)
                self.assertIn("Waitress is unavailable", str(ctx.exception))

    def test_lifecycle_shutdown_behavior(self) -> None:
        # 1. Active monitoring -> stop() called once even if shutdown() called twice
        ctrl_active = MagicMock()
        ctrl_active.get_status.return_value = {"monitoring_state": "running"}
        lc = ServerLifecycle(ctrl_active)
        lc.shutdown()
        lc.shutdown()
        ctrl_active.stop.assert_called_once()

        # 2. Stopped monitoring -> stop() not called
        ctrl_idle = MagicMock()
        ctrl_idle.get_status.return_value = {"monitoring_state": "stopped"}
        lc_idle = ServerLifecycle(ctrl_idle)
        lc_idle.shutdown()
        ctrl_idle.stop.assert_not_called()

        # 3. Stop exception does not mask primary server exception
        ctrl_boom = MagicMock()
        ctrl_boom.get_status.return_value = {"monitoring_state": "running"}
        ctrl_boom.stop.side_effect = RuntimeError("stop boom")
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(controller=ctrl_boom, config={"FRONTEND_DIST_DIR": str(Path(tmp) / "dist")})

            def failing_serve(_app, **_kw):
                raise RuntimeError("primary server boom")

            with redirect_stdout(io.StringIO()):
                with self.assertRaises(RuntimeError) as ctx:
                    serve_application(app, serve_fn=failing_serve)
            self.assertEqual(str(ctx.exception), "primary server boom")
            ctrl_boom.stop.assert_called_once()

        # 4. KeyboardInterrupt cleanly triggers shutdown without crashing
        ctrl_kbd = MagicMock()
        ctrl_kbd.get_status.return_value = {"monitoring_state": "running"}
        with tempfile.TemporaryDirectory() as tmp:
            app_kbd = create_app(controller=ctrl_kbd, config={"FRONTEND_DIST_DIR": str(Path(tmp) / "dist")})

            def kbd_serve(_app, **_kw):
                raise KeyboardInterrupt()

            with redirect_stdout(io.StringIO()):
                serve_application(app_kbd, serve_fn=kbd_serve)
            ctrl_kbd.stop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
