"""
Centralized configuration for PayShield Commander.

All settings are loaded from environment variables with sensible defaults.
For local development, copy .env.example to .env and customize.
"""

import os
from pathlib import Path

# ── Paths ──
BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
LOG_FILE = BASE_DIR / "payshield.log"

# ── HSM Connection ──
HSM_IP = os.getenv("HSM_IP", "10.0.0.1")
HSM_PORT = os.getenv("HSM_PORT", "1500")

# ── Server ──
SERVER_HOST = os.getenv("SERVER_HOST", "0.0.0.0")
SERVER_PORT = int(os.getenv("SERVER_PORT", "8080"))

# ── SSL (optional — auto-detected) ──
SSL_KEYFILE = BASE_DIR / "server.key"
SSL_CERTFILE = BASE_DIR / "server.crt"

# ── Key Type Parameters ──
# Maps key type names to PayShield A0 command parameters
KEY_TYPE_PARAMS = {
    "BDK": {"Key_Usage": "B0", "mode": "X", "description": "Base Derivation Key"},
    "ZPK": {"Key_Usage": "72", "mode": "N", "description": "Zone PIN Key"},
    "ZEK": {"Key_Usage": "22", "mode": "N", "description": "Zone Encryption Key"},
    "ZAK": {"Key_Usage": "M3", "mode": "N", "description": "Zone Authentication Key"},
    "LMK": {"Key_Usage": "52", "mode": "N", "description": "Local Master Key"},
}
