"""Production Waitress serving and clean shutdown lifecycle for NetSentry."""

from __future__ import annotations

import atexit
import logging
import signal
import socket
import threading
from typing import Any, Callable, Optional
import webbrowser

from flask import Flask

logger = logging.getLogger(__name__)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_WAITRESS_THREADS = 8
_ACTIVE_MONITORING_STATES = frozenset({"starting", "running", "stopping"})


class ServerLifecycle:
    """Idempotent shutdown coordinator for NetSentry's MonitoringController."""

    def __init__(self, controller: Any) -> None:
        self._controller = controller
        self._lock = threading.Lock()
        self._shut_down = False
        self._signals_registered = False

    @property
    def is_shut_down(self) -> bool:
        with self._lock:
            return self._shut_down

    def shutdown(self) -> None:
        """Stop monitoring cleanly if active; safe and idempotent on repeat calls."""
        with self._lock:
            if self._shut_down:
                return
            self._shut_down = True

        if self._controller is None:
            return

        try:
            status = self._controller.get_status()
            state = status.get("monitoring_state") if isinstance(status, dict) else None
            if state in _ACTIVE_MONITORING_STATES:
                logger.info("Stopping active NetSentry monitoring during shutdown (state=%s)...", state)
                self._controller.stop()
        except Exception as exc:
            logger.exception("Error while stopping monitoring during server shutdown: %s", exc)

    def register_handlers(self) -> None:
        """Register atexit and termination signal handlers once on the main thread."""
        with self._lock:
            if self._signals_registered:
                return
            self._signals_registered = True

        atexit.register(self.shutdown)

        if threading.current_thread() is not threading.main_thread():
            return

        def _handle_signal(signum: int, _frame: Any) -> None:
            logger.info("Received termination signal %s; shutting down NetSentry...", signum)
            self.shutdown()
            raise SystemExit(0)

        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _handle_signal)
                except (OSError, ValueError):
                    pass


def _open_local_browser(
    url: str, open_fn: Optional[Callable[[str], Any]] = None
) -> bool:
    """Open only a local 127.0.0.1 URL in the user's browser; never fails startup."""
    if not url.startswith("http://127.0.0.1:"):
        logger.warning("Refusing to open non-local browser URL: %s", url)
        return False
    launcher = webbrowser.open if open_fn is None else open_fn
    try:
        launcher(url)
        return True
    except Exception as exc:
        logger.warning("Unable to open browser automatically for %s: %s", url, exc)
        return False


def _wait_and_open_browser(
    host: str,
    port: int,
    stop_event: threading.Event,
    *,
    open_fn: Optional[Callable[[str], Any]] = None,
    timeout_seconds: float = 10.0,
) -> None:
    """Wait until the local TCP port accepts connections, then open the browser."""
    url = f"http://{host}:{port}"
    deadline = threading.Event()
    import time

    end_time = time.monotonic() + timeout_seconds
    while not stop_event.is_set() and time.monotonic() < end_time:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                _open_local_browser(url, open_fn=open_fn)
                return
        except OSError:
            deadline.wait(0.1)


def serve_application(
    app: Flask,
    *,
    host: str = DEFAULT_HOST,
    port: int = 5000,
    threads: int = DEFAULT_WAITRESS_THREADS,
    open_browser: bool = False,
    browser_open_fn: Optional[Callable[[str], Any]] = None,
    serve_fn: Optional[Callable[..., Any]] = None,
) -> None:
    """Serve the NetSentry Flask app locally via Waitress with clean shutdown."""
    if host != DEFAULT_HOST:
        raise ValueError(
            f"NetSentry only supports loopback binding ({DEFAULT_HOST}); got {host!r}."
        )

    if serve_fn is None:
        try:
            from waitress import serve as waitress_serve
        except ImportError as exc:
            raise RuntimeError(
                "Waitress is unavailable. Install runtime dependencies with "
                "'pip install -r requirements.txt'."
            ) from exc
        serve_fn = waitress_serve

    controller = app.extensions.get("monitoring_controller")
    lifecycle = ServerLifecycle(controller)
    lifecycle.register_handlers()

    dist_dir = app.extensions.get("frontend_dist_dir")
    dist_ready = bool(dist_dir and (dist_dir / "index.html").is_file())
    db_mgr = app.extensions.get("db_manager")
    db_info = str(db_mgr.db_path) if db_mgr is not None else "in-memory/injected"

    logger.info("NetSentry serving locally at http://%s:%d (threads=%d)", host, port, threads)
    logger.info("NetSentry database path: %s", db_info)
    if dist_ready:
        logger.info("Frontend production build available: %s", dist_dir)
    else:
        logger.warning(
            "Frontend production build not found at %s; serving API only. "
            "Run 'npm --prefix frontend run build' or use the Vite dev server.",
            dist_dir,
        )

    print(f"Serving NetSentry locally at http://{host}:{port}")
    if not dist_ready:
        print(
            f"Note: Built frontend not found at {dist_dir}. "
            "Run 'npm --prefix frontend run build' for single-server UI."
        )

    browser_stop = threading.Event()
    browser_thread: Optional[threading.Thread] = None
    if open_browser:
        browser_thread = threading.Thread(
            target=_wait_and_open_browser,
            args=(host, port, browser_stop),
            kwargs={"open_fn": browser_open_fn},
            name="NetSentry-BrowserLaunch",
            daemon=True,
        )
        browser_thread.start()

    try:
        serve_fn(app, host=host, port=port, threads=threads)
    except KeyboardInterrupt:
        logger.info("KeyboardInterrupt received; shutting down NetSentry...")
    finally:
        browser_stop.set()
        if browser_thread is not None and browser_thread.is_alive():
            browser_thread.join(timeout=0.5)
        lifecycle.shutdown()
