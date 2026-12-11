from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path


LOGGER_NAME = "malpa"


def configure_logging(
    log_dir: str | Path = "logs",
    *,
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG,
) -> Path:
    """Configure concise console logging and detailed application logging.

    The application's ``malpa`` logger emits DEBUG messages to the file
    handler while the console receives INFO and above by default. Third-party
    libraries are intentionally not forced to DEBUG, which prevents their
    internals from flooding the run log.
    """

    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    logfile = log_path / f"run-{timestamp}.log"

    root_logger = logging.getLogger()
    root_logger.setLevel(min(console_level, logging.INFO))
    root_logger.handlers.clear()

    application_logger = logging.getLogger(LOGGER_NAME)
    application_logger.setLevel(logging.DEBUG)
    application_logger.propagate = True

    console_handler = logging.StreamHandler()
    console_handler.setLevel(console_level)
    console_handler.setFormatter(
        logging.Formatter(
            "%(asctime)s %(levelname)-5s %(message)s",
            datefmt="%H:%M:%S",
        )
    )

    file_handler = logging.FileHandler(logfile, mode="w", encoding="utf-8")
    file_handler.setLevel(file_level)
    file_handler.setFormatter(
        logging.Formatter(
            "%(asctime)s %(levelname)-8s %(name)s "
            "[%(funcName)s:%(lineno)d] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )

    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)

    return logfile
