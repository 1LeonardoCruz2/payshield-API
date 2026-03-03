"""
PayShield HSM Command Implementations.

Implements the following Thales PayShield 10K host commands:

    NO  — Perform Diagnostics (connection health check)
    A0  — Generate a Key (symmetric key generation)
    A6  — Import a Key (import keyblock under LMK)
    A8  — Export a Key (export as TR-31 keyblock)

All commands follow the PayShield TCP protocol:
    Request:  [2-byte length] + [4-byte header "0000"] + [2-byte cmd] + [params]
    Response: [2-byte length] + [4-byte header "0000"] + [2-byte resp] + [2-byte error] + [data]

Response field offsets (after TCP length prefix):
    response[0:4]   → Message header ("0000")
    response[4:6]   → Response command code
    response[6:8]   → Error code for 2-char commands (NO→NP)
    response[8:10]  → Error code for 4-char commands (A0→A1, A6→A7, A8→A9)
"""

from config.logger import get_logger
from engine.connection import connect_to_payshield
from engine.utils import join_bytes, load_hsm_config
from engine.error_codes import validate_response

logger = get_logger(__name__)


# ── ZMK for key import/export operations ──
# This is the Zone Master Key encrypted under LMK.
# Replace with your own ZMK from your HSM configuration.
ZMK = b"S1009652TN00S000104AF4776B3D6B3175452EEE9E066F536BCBC4440366C10A7C754E51DF9ED27BD2BCAAB20069AF0D7"


def check_connection() -> dict:
    """
    Verify HSM connectivity using the NO (Perform Diagnostics) command.

    Returns:
        dict with HSM firmware info, error code, and connection status.
    """
    logger.info("Checking HSM connection (NO command)")
    hsm_address = load_hsm_config()

    try:
        command = join_bytes([
            b"0000",   # Message Header
            b"NO",     # Command Code
            b"00",     # Mode Flag (00 = basic diagnostics)
        ])

        response = connect_to_payshield(hsm_address, command)

        # Parse response fields
        response_code = response[6:8].decode("ascii")     # "NP"
        error_code = response[8:10].decode("ascii")        # "00" = success
        io_buffer = response[10:11].decode("ascii")
        ethernet = response[11:12].decode("ascii")
        tcp_sockets = response[12:14].decode("ascii")
        firmware = response[14:23].decode("ascii")

        logger.info(
            "HSM OK — firmware=%s, error=%s, sockets=%s",
            firmware, error_code, tcp_sockets,
        )

        return {
            "success": error_code == "00",
            "response_code": response_code,
            "error_code": error_code,
            "io_buffer_size": io_buffer,
            "ethernet_type": ethernet,
            "tcp_sockets": tcp_sockets,
            "firmware": firmware,
        }

    except ConnectionError as e:
        logger.error("HSM connection failed: %s", e)
        return {"success": False, "error": str(e)}
    except Exception as e:
        logger.error("Unexpected error in check_connection: %s", e)
        return {"success": False, "error": str(e)}


def generate_key(key_usage: str, mode: str) -> dict:
    """
    Generate a symmetric key using the A0 command.

    Args:
        key_usage: Key usage code (e.g. "B0" for BDK, "72" for ZPK).
        mode: Mode of use ("X" = any, "N" = no restriction).

    Returns:
        dict with generated key (under LMK), KCV, and error code.

    Raises:
        Exception: On HSM communication or protocol errors.
    """
    logger.info("Generating key — usage=%s, mode=%s", key_usage, mode)
    hsm_address = load_hsm_config()

    command = join_bytes([
        b"0000",                    # Message Header
        b"A0",                      # Command Code
        b"0",                       # Mode (0 = generate)
        b"FFF",                     # Key Type (FFF = use key usage field)
        b"S",                       # Key Scheme (S = variant)
        b"%",                       # Delimiter
        b"01",                      # LMK Identifier
        b"#",                       # Delimiter
        key_usage.encode(),         # Key Usage (B0, 72, 52, 22, M3)
        b"T2",                      # Algorithm (T2 = Triple-DES, double length)
        mode.encode(),              # Mode of Use (X, N)
        b"00",                      # Key Version Number
        b"S",                       # Exportability (S = sensitive)
        b"00",                      # Number of Optional Blocks
    ])

    response = connect_to_payshield(hsm_address, command)

    # Parse A1 response
    response_code = response[6:8].decode("ascii")      # "A1"
    error_code = response[8:10].decode("ascii")         # "00" = success
    key = response[10:107].decode("ascii")              # Key encrypted under LMK
    kcv = response[107:113].decode("ascii")             # Key Check Value (6 hex chars)

    logger.info("Key generated — cmd=%s, error=%s, kcv=%s", response_code, error_code, kcv)

    return {
        "response_code": response_code,
        "error_code": error_code,
        "key": key,
        "kcv": kcv,
    }


def import_key(key: str, kcv: str, key_usage: str) -> dict:
    """
    Import a key into the HSM using the A6 command.

    Args:
        key: Key encrypted under ZMK (keyblock format).
        kcv: Expected Key Check Value for verification.
        key_usage: Key usage identifier for the imported key.

    Returns:
        dict with imported key under LMK, KCV, and verification result.
    """
    logger.info("Importing key (A6) — usage=%s", key_usage)
    hsm_address = load_hsm_config()

    command = join_bytes([
        b"0000",                # Message Header
        b"A6",                  # Command Code
        b"FFF",                 # Key Type
        ZMK,                    # Zone Master Key
        key.encode(),           # Key to import
        b"S",                   # Key Scheme
        b"%",                   # Delimiter
        b"01",                  # LMK Identifier
        b"#",                   # Delimiter
        key_usage.encode(),     # Key Usage
        b"00",                  # Key Version Number
    ])

    response = connect_to_payshield(hsm_address, command)
    error_code, description = validate_response(response, "A7")

    if error_code != "00":
        return {
            "success": False,
            "error_code": error_code,
            "error": f"HSM error {error_code}: {description}",
        }

    response_code = response[6:8].decode("ascii")
    error_code = response[8:10].decode("ascii")
    key_under_lmk = response[10:107].decode("ascii")
    key_check_value = response[107:113].decode("ascii")
    kcv_match = kcv == key_check_value[:len(kcv)]

    logger.info(
        "Import OK — cmd=%s, error=%s, kcv_match=%s",
        response_code, error_code, kcv_match,
    )

    return {
        "success": True,
        "response_code": response_code,
        "error_code": error_code,
        "key_under_lmk": key_under_lmk,
        "kcv": key_check_value,
        "kcv_expected": kcv,
        "kcv_match": kcv_match,
    }


def export_key(key: str, mode: str = "KEYBLOCK") -> dict:
    """
    Export a key from the HSM using the A8 command.

    Args:
        key: Key encrypted under LMK to export.
        mode: Export mode — "KEYBLOCK" (TR-31) or "LEGACY".

    Returns:
        dict with exported keyblock and KCV.
    """
    logger.info("Exporting key (A8) — mode=%s", mode)
    hsm_address = load_hsm_config()

    if mode.upper() == "KEYBLOCK":
        command = join_bytes([
            b"0000",                # Message Header
            b"A8",                  # Command Code
            b"FFF",                 # Key Type
            ZMK,                    # Zone Master Key
            key.encode(),           # Key under LMK
            b"R",                   # Key Scheme (R = TR-31 keyblock)
            b"%",                   # Delimiter
            b"01",                  # LMK Identifier
            b"&",                   # Delimiter
            b"N",                   # Modified Exportability
            b"$",                   # Delimiter
            b"00",                  # Number of Optional Blocks
            b"!",                   # Delimiter
            b"B",                   # Key Block Version ID
        ])
    else:
        command = join_bytes([
            b"0000",                # Message Header
            b"A8",                  # Command Code
            b"009",                 # Key Type (legacy)
            b"U30DA2FF8FD8AA5F51460A72CB793C348",   # ZMK (legacy)
            b"U876B0A5B98FA0EC17EE85FFF4F45EF6D",   # Key under ZMK
            b"R",                   # Key Scheme
            b"%",                   # Delimiter
            b"00",                  # LMK
            b"&",                   # Delimiter
            b"B0",                  # Key Usage
            b"N",                   # Mode of Use
            b"00",                  # Key Version Number
            b"S",                   # Exportability
            b"00",                  # Number of Optional Blocks
            b"!",                   # Delimiter
            b"B",                   # Key Block Version ID
        ])

    response = connect_to_payshield(hsm_address, command)
    error_code, description = validate_response(response, "A9")

    if error_code != "00":
        return {
            "success": False,
            "error_code": error_code,
            "error": f"HSM error {error_code}: {description}",
        }

    response_code = response[6:8].decode("ascii")
    error_code = response[8:10].decode("ascii")
    keyblock = response[10:91].decode("ascii")
    kcv = response[91:97].decode("ascii")

    logger.info("Export OK — cmd=%s, error=%s", response_code, error_code)

    return {
        "success": True,
        "response_code": response_code,
        "error_code": error_code,
        "keyblock": keyblock,
        "kcv": kcv,
    }
