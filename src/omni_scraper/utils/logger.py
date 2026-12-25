import logging
import logging.handlers
from pathlib import Path

from ..config.settings import config
from ..core.telemetry import StructuredJsonFormatter


def setup_logger(name=__name__):
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    level_name = config.get("logging.level") or "INFO"
    log_level = getattr(logging, level_name.upper(), logging.INFO)
    logger.setLevel(log_level)

    use_json = bool(config.get("logging.json_format", True))
    formatter = (
        StructuredJsonFormatter()
        if use_json
        else logging.Formatter(
            config.get("logging.format")
            or "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )
    )

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    try:
        log_dir = Path(config.base_dir) / "logs"
        log_dir.mkdir(exist_ok=True, parents=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_dir / config.get("logging.file", "omni_scraper.log"),
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        # Read-only container rootfs writes structured JSON logs strictly to stdout/stderr
        pass

    return logger


logger = setup_logger(__name__)
