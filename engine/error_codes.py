"""
PayShield Error Code Definitions.

Complete mapping of Thales PayShield 10K error codes to human-readable
descriptions, plus validation utilities.

Reference: Thales PayShield 10K Host Command Reference Manual.
"""

from typing import Dict, Optional, Tuple

from config.logger import get_logger

logger = get_logger(__name__)

# ── Complete Error Code Map ──

ERROR_CODES: Dict[str, str] = {
    "00": "No error",
    "01": "Verification failure or warning of imported key parity error",
    "02": "Key inappropriate length for algorithm",
    "04": "Invalid key type code",
    "05": "Invalid key length flag",
    "06": "Invalid Message/Data Block Length field",
    "10": "Source key parity error",
    "11": "Destination key parity error or key all zeros",
    "12": "Contents of user storage not available. Reset, power-down or overwrite",
    "13": "Invalid LMK Identifier",
    "14": "PIN encrypted under LMK pair 02-03 is invalid",
    "15": "Invalid input data (invalid format, invalid characters, or not enough data provided)",
    "16": "Console or printer not ready or not connected",
    "17": "HSM not authorized, or operation prohibited by security settings",
    "18": "Document format definition not loaded",
    "19": "Specified Diebold Table is invalid",
    "20": "PIN block does not contain valid values",
    "21": "Invalid index value, or index/block count would cause an overflow condition",
    "22": "Invalid account number",
    "23": "Invalid PIN block format code",
    "24": "PIN is fewer than 4 or more than 12 digits in length",
    "25": "Decimalization Table error",
    "26": "Invalid key scheme",
    "27": "Incompatible key length",
    "28": "Invalid key type",
    "29": "Key function not permitted",
    "30": "Invalid reference number",
    "31": "Insufficient solicitation entries for batch",
    "32": "LIC007 (AES) not installed",
    "33": "LMK key change storage is corrupted",
    "39": "Fraud detection",
    "40": "Invalid checksum",
    "41": "Internal hardware/software error: bad RAM, invalid error codes, etc.",
    "42": "DES failure",
    "43": "RSA Key Generation Failure",
    "46": "Invalid tag for encrypted PIN",
    "47": "Algorithm not licensed",
    "49": "Private key error, report to supervisor",
    "51": "Invalid message header",
    "65": "Transaction Key Scheme set to None",
    "67": "Command not licensed",
    "68": "Command has been disabled",
    "69": "PIN block format has been disabled",
    "74": "Invalid digest info syntax (no hash mode only)",
    "75": "Single length key masquerading as double or triple length key",
    "76": "RSA public key length error or RSA encrypted data length error",
    "77": "Clear data block error",
    "78": "Private key length error",
    "79": "Hash algorithm object identifier error",
    "80": "Data length error. The amount of MAC data is greater than or less than expected",
    "81": "Invalid certificate header",
    "82": "Invalid check value length",
    "83": "Key block format error",
    "84": "Key block check value error",
    "85": "Invalid OAEP Mask Generation Function",
    "86": "Invalid OAEP MGF Hash Function",
    "87": "OAEP Parameter Error",
    "90": "Data parity error in the request message received by the HSM",
    "91": "LRC character does not match the value computed over the input data",
    "92": "Count value (for Command/Data field) is not between limits or is incorrect",
    "A1": "Incompatible LMK schemes",
    "A2": "Incompatible LMK identifiers",
    "A3": "Incompatible key block LMK identifiers",
    "A4": "Key block authentication failure",
    "A5": "Incompatible key length",
    "A6": "Invalid key usage",
    "A7": "Invalid algorithm",
    "A8": "Invalid mode of use",
    "A9": "Invalid key version number",
    "AA": "Invalid export field",
    "AB": "Invalid number of optional blocks",
    "AC": "Optional header block error",
    "AD": "Key status optional block error",
    "AE": "Invalid start date/time",
    "AF": "Invalid end date/time",
    "B0": "Invalid encryption mode",
    "B1": "Invalid authentication mode",
    "B2": "Miscellaneous key block error",
    "B3": "Invalid number of optional blocks",
    "B4": "Optional block data error",
    "B5": "Incompatible components",
    "B6": "Incompatible key status optional blocks",
    "B7": "Invalid change field",
    "B8": "Invalid old value",
    "B9": "Invalid new value",
    "BA": "No key status block in the key block",
    "BB": "Invalid wrapping key",
    "BC": "Repeated optional block",
    "BD": "Incompatible key types",
    "BE": "Invalid key block header ID",
}

# ── Critical error codes that need immediate attention ──
CRITICAL_CODES = {"41", "42", "43", "49", "12", "17", "33"}


# ── Functions ──

def check_error_code(error_code: str) -> str:
    """Look up a PayShield error code and return its description."""
    desc = ERROR_CODES.get(error_code.upper(), "Unknown error code")
    if error_code != "00":
        logger.warning("PayShield error %s: %s", error_code, desc)
    return desc


def is_success(error_code: str) -> bool:
    """Return True if the error code indicates success."""
    return error_code == "00"


def is_critical(error_code: str) -> bool:
    """Return True if the error code is a critical hardware/system error."""
    return error_code in CRITICAL_CODES


def validate_response(response: bytes, expected_command: str) -> Tuple[str, str]:
    """
    Validate a PayShield response and extract the error code.

    Args:
        response: Raw response bytes from PayShield.
        expected_command: Expected response command (e.g. "A1", "NP").

    Returns:
        Tuple of (error_code, description).

    Raises:
        PayShieldError: If response is too short or contains a critical error.
    """
    if len(response) < 10:
        raise PayShieldError("00", "Invalid response: too short")

    try:
        error_code = response[8:10].decode("ascii")
    except UnicodeDecodeError:
        raise PayShieldError("00", "Invalid response: error code not ASCII")

    if is_critical(error_code):
        raise PayShieldCriticalError(error_code)

    desc = ""
    if not is_success(error_code):
        desc = ERROR_CODES.get(error_code.upper(), "Unknown error code")
        logger.error(
            "PayShield %s failed — error %s: %s", expected_command, error_code, desc
        )
    else:
        logger.debug("PayShield %s succeeded", expected_command)

    return error_code, desc


# ── Exceptions ──

class PayShieldError(Exception):
    """Exception for PayShield operational errors."""

    def __init__(self, error_code: str, message: Optional[str] = None):
        self.code = error_code
        self.description = check_error_code(error_code)
        self.message = message or self.description
        super().__init__(f"PayShield error {error_code}: {self.message}")


class PayShieldCriticalError(PayShieldError):
    """Exception for critical PayShield errors requiring immediate attention."""
    pass
