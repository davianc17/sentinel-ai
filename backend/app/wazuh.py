"""Explicit local CLI for polling or inspecting one Wazuh source."""

import argparse
import json
import logging
import os
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from app.config import configure_logging, load_settings
from app.database import DATA_DIR, engine
from app.migrations import migrate
from app.services.wazuh_config import WazuhConfig
from app.services.wazuh_ingestion import poll, source_status
from app.services.wazuh_transport import WazuhError, WazuhSearch

logger = logging.getLogger(__name__)


def main() -> None:
    configure_logging(load_settings().log_level)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("poll", "status"))
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()

    try:
        config = WazuhConfig.model_validate_json(args.config.read_bytes())
    except OSError:
        parser.exit(1, "Could not read the Wazuh configuration file.\n")
    except ValidationError as error:
        fields = {
            item["loc"][0] for item in error.errors(include_input=False) if item["loc"]
            and item["loc"][0] in WazuhConfig.model_fields
        }
        summary = ", ".join(sorted(fields)) or "connector configuration"
        parser.exit(1, f"Invalid Wazuh configuration. Review {summary}.\n")

    try:
        if args.command == "poll":
            username = os.environ.get("SENTINEL_WAZUH_USERNAME")
            password = os.environ.get("SENTINEL_WAZUH_PASSWORD")
            if not username or not password:
                raise WazuhError("Polling requires the configured read-only service identity")
            with WazuhSearch(config, auth=(username, password)) as search:
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                migrate(engine)
                result = poll(engine, search)
                logger.info(
                    "Wazuh poll finished (source=%s pages=%s imported=%s duplicates=%s completed=%s)",
                    config.source_key, result["pages"], result["imported"],
                    result["duplicates"], result["window_completed"],
                )
        else:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            migrate(engine)
            result = source_status(engine, config)
    except WazuhError as error:
        parser.exit(1, f"{error}\n")
    except (SQLAlchemyError, RuntimeError, OSError):
        parser.exit(1, "Could not open local SQLite storage or initialize trusted TLS.\n")

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
