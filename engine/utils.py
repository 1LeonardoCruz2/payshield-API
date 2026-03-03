"""
Utility functions for PayShield Commander.

Helpers for byte manipulation, HSM config loading, and CSV parsing.
"""

import io
import yaml
from pathlib import Path
from typing import List

import pandas as pd

from config.logger import get_logger
from config.settings import HSM_IP, HSM_PORT

logger = get_logger(__name__)


def join_bytes(byte_arrays: List[bytes]) -> bytes:
    """Concatenate a list of byte arrays into a single byte string."""
    return b"".join(byte_arrays)


def load_hsm_config(connection_type: str = "keyblock") -> str:
    """
    Load HSM address from config/hsm.yaml (fallback to env vars).

    Returns:
        Address string in "host:port" format.
    """
    config_path = Path("config/hsm.yaml")

    try:
        with open(config_path, "r") as f:
            config = yaml.safe_load(f)

        ip = config["hsm"]["ip"]
        port = config["hsm"]["port"]
        address = f"{ip}:{port}"
        logger.debug("HSM address (%s): %s", connection_type, address)
        return address

    except FileNotFoundError:
        address = f"{HSM_IP}:{HSM_PORT}"
        logger.debug("hsm.yaml not found, using env: %s", address)
        return address
    except KeyError as e:
        logger.error("Missing key in hsm.yaml: %s", e)
        raise


async def parse_csv_column(file_content: bytes, column: str) -> List[str]:
    """
    Parse a CSV and return all values from a specific column.

    Args:
        file_content: Raw CSV bytes.
        column: Column name to extract.

    Returns:
        List of non-null string values.

    Raises:
        ValueError: If the column does not exist in the CSV.
    """
    text = file_content.decode("utf-8")
    df = pd.read_csv(io.StringIO(text))

    if column not in df.columns:
        available = ", ".join(df.columns.tolist())
        raise ValueError(f"Column '{column}' not found. Available: {available}")

    values = df[column].dropna().astype(str).tolist()
    logger.info("CSV parsed — column='%s', %d values", column, len(values))
    return values
