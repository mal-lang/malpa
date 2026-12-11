from __future__ import annotations

import logging
from pathlib import Path

from malpa.logging_config import configure_logging


def test_configure_logging_creates_detailed_log_file(tmp_path: Path) -> None:
    logfile = configure_logging(tmp_path)

    logger = logging.getLogger("malpa.test")
    logger.debug("debug message")
    logger.info("info message")

    for handler in logging.getLogger().handlers:
        handler.flush()

    assert logfile.exists()
    content = logfile.read_text(encoding="utf-8")
    assert "debug message" in content
    assert "info message" in content
