"""Logging configuration for the DarkBrute.

Provides a unified logging setup that writes to both the terminal and a
log file.  This prevents the terminal from being flooded with proxy
errors while still giving you full visibility when debugging.

Usage
-----
    from darkbrute.logging_config import setup_logging

    # At application entry point (before any workers start):
    setup_logging()

    # Or with custom options:
    setup_logging(level="INFO", log_file="logs/darkbrute.log")

What it does
------------
1. Configures the root ``darkbrute`` logger hierarchy.
2. Adds a **file handler** that rotates daily (``logs/darkbrute.log``, max
   50 MB per file, keeps 5 archives).
3. Adds a **console handler** for terminal output.
4. Uses a ``Filter`` to optionally suppress noisy proxy errors from
   flooding the console (they still appear in the file).

Proxy error suppression
-----------------------
When ``suppress_proxy_console`` is ``True`` (the default) proxy-related
errors (``ProxyConnectionError``, ``GeneralProxyError``,
``TimeoutError``) are still logged at their normal level to the file,
but are downgraded to ``DEBUG`` on the console so the terminal stays
readable during a bruteforce run.

Set it to ``False`` if you want all proxy errors to appear on the
console just like they do today.
"""
from __future__ import annotations

import asyncio
import logging
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Default paths
# ---------------------------------------------------------------------------

DEFAULT_LOG_DIR = Path("logs")
DEFAULT_LOG_FILE = DEFAULT_LOG_DIR / "darkbrute.log"
MAX_LOG_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB
LOG_FILE_BACKUPS = 5

# Logger names that we manage.
MANAGED_LOGGERS = (
    "darkbrute",
    "darkbrute.bruteforcer",
    "darkbrute.proxy_pool",
    "darkbrute.protocols",
    "darkbrute.db",
    "darkbrute.gui",
    "darkbrute.cli",
    "darkbrute.ratelimit",
    "darkbrute.proxy_engine",
)

# Proxy-related exception type names (strings, not objects) so we avoid
# import-time circular dependencies.
_PROXY_ERROR_NAMES = frozenset({
    "ProxyConnectionError",
    "GeneralProxyError",
    "TimeoutError",
    "asyncio.TimeoutError",
})


# ---------------------------------------------------------------------------
# Filter
# ---------------------------------------------------------------------------

class ProxyErrorFilter(logging.Filter):
    """Downgrades proxy errors on the console to DEBUG.

    If *suppress* is True (default) messages whose body contains a
    proxy error name are kept at INFO level for the file handler but
    returned as DEBUG for the console handler.
    """

    def __init__(self, suppress: bool = True) -> None:
        super().__init__()
        self.suppress = suppress

    def filter(self, record: logging.LogRecord) -> bool:
        if not self.suppress:
            return True

        # Check if this record's message mentions a proxy error.
        msg = record.getMessage()
        for name in _PROXY_ERROR_NAMES:
            if name in msg:
                # Keep it for the file (return True) but tell the console
                # handler to treat it as DEBUG by lowering the level.
                record.levelno = logging.DEBUG
                return True
        return True


# ---------------------------------------------------------------------------
# Setup helpers
# ---------------------------------------------------------------------------

def _build_file_handler(log_file: Path) -> RotatingFileHandler:
    """Create a rotating file handler for the DarkBrute log."""
    handler = RotatingFileHandler(
        log_file,
        maxBytes=MAX_LOG_SIZE_BYTES,
        backupCount=LOG_FILE_BACKUPS,
        encoding="utf-8",
    )
    handler.setLevel(logging.DEBUG)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)
    return handler


def _build_console_handler() -> logging.StreamHandler:
    """Create a console (stdout) handler."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)

    # Attach proxy error filter so proxy errors are downgraded to DEBUG.
    handler.addFilter(ProxyErrorFilter(suppress=True))
    return handler


def setup_logging(
    *,
    level: str = "INFO",
    log_file: Optional[Path | str] = None,
    log_dir: Optional[Path | str] = None,
    enable_file: bool = True,
    enable_console: bool = True,
    verbose: bool = False,
) -> None:
    """Set up logging for the DarkBrute.

    This should be called once at application startup.  It configures
    the root ``darkbrute`` logger and all known child loggers.

    Parameters
    ----------
    level:
        Log level string (e.g. ``"DEBUG"``, ``"INFO"``, ``"WARNING"``).
    log_file:
        Path to the log file.  Defaults to ``logs/darkbrute.log``.
    log_dir:
        Directory for log files (overridden by *log_file* if given).
    enable_file:
        If ``True`` (default), add a rotating file handler.
    enable_console:
        If ``True`` (default), add a console handler with proxy error
        suppression.
    verbose:
        If ``True``, set the root log level to DEBUG.
    """
    log_dir = Path(log_dir) if log_dir else DEFAULT_LOG_DIR
    log_file = Path(log_file) if log_file else DEFAULT_LOG_FILE / "darkbrute.log"
    effective_level = logging.DEBUG if verbose else getattr(logging, level.upper(), logging.INFO)

    # Ensure log directory exists.
    log_file.parent.mkdir(parents=True, exist_ok=True)

    # Configure the root ``darkbrute`` logger.
    root_logger = logging.getLogger("darkbrute")
    root_logger.setLevel(effective_level)

    # Remove any existing handlers (idempotent).
    root_logger.handlers.clear()

    # File handler.
    if enable_file:
        fh = _build_file_handler(log_file)
        root_logger.addHandler(fh)
        print(f"📝 Logging to file: {log_file}", file=sys.stdout)

    # Console handler.
    if enable_console:
        ch = _build_console_handler()
        root_logger.addHandler(ch)

    # Propagate to child loggers.
    for name in MANAGED_LOGGERS:
        child = logging.getLogger(name)
        child.setLevel(effective_level)
        child.propagate = True  # propagate to darkbrute root

    # Set asyncio log level so it doesn't produce duplicate messages.
    async_logger = logging.getLogger("asyncio")
    async_logger.setLevel(logging.WARNING)

    print(f"🔍 DarkBrute logging configured: level={level}, verbose={verbose}",
          file=sys.stdout)
