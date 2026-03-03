"""
PayShield TCP Connection Module.

Implements the Thales PayShield proprietary TCP protocol:

    ┌──────────────┬─────────────────────┐
    │ 2 bytes      │ N bytes             │
    │ Length (BE)   │ Command Data        │
    └──────────────┴─────────────────────┘

Usage:
    response = connect_to_payshield("10.0.0.1:1500", command_bytes)
"""

import socket
import struct
from typing import Tuple

from config.logger import get_logger

logger = get_logger(__name__)

# Default timeout for HSM connections (seconds)
DEFAULT_TIMEOUT = 30


class PayShieldConnection:
    """Manages TCP connections to a PayShield HSM."""

    def __init__(self, host: str, port: int, timeout: int = DEFAULT_TIMEOUT):
        self.host = host
        self.port = port
        self.timeout = timeout

    def send_command(self, command_message: bytes) -> bytes:
        """
        Send a command to the PayShield and return the raw response.

        Args:
            command_message: Complete command bytes (header + command code + params).

        Returns:
            Raw response bytes from the HSM (includes 2-byte length prefix).

        Raises:
            ConnectionError: On timeout, socket errors, or unexpected failures.
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect((self.host, self.port))

                # Build TCP frame: [2-byte length (big-endian)] + [command data]
                length = len(command_message)
                length_bytes = struct.pack(">H", length)
                tcp_message = length_bytes + command_message

                logger.debug(
                    "TX → %s:%s | len=%d | hex=%s",
                    self.host, self.port, length, tcp_message.hex().upper(),
                )

                sock.send(tcp_message)

                # Receive full response (PayShield responses fit in a single recv)
                response = sock.recv(4096)

                logger.debug(
                    "RX ← %s:%s | len=%d | hex=%s",
                    self.host, self.port, len(response), response.hex().upper(),
                )

                return response

        except socket.timeout:
            logger.error("Timeout connecting to HSM %s:%s", self.host, self.port)
            raise ConnectionError(
                f"HSM did not respond within {self.timeout}s at {self.host}:{self.port}"
            )
        except socket.error as e:
            logger.error("Socket error with HSM %s:%s — %s", self.host, self.port, e)
            raise ConnectionError(f"Socket error: {e}")
        except Exception as e:
            logger.error("Unexpected error with HSM %s:%s — %s", self.host, self.port, e)
            raise ConnectionError(f"Unexpected error: {e}")


def connect_to_payshield(address: str, command_message: bytes) -> bytes:
    """
    One-shot convenience function: connect, send, receive, disconnect.

    Args:
        address: HSM address as "host:port" string.
        command_message: Complete command bytes to send.

    Returns:
        Raw response bytes (includes 2-byte TCP length header).
    """
    host, port_str = address.split(":")
    conn = PayShieldConnection(host, int(port_str))
    return conn.send_command(command_message)


def parse_address(address: str) -> Tuple[str, int]:
    """Parse 'host:port' string into (host, port) tuple."""
    host, port_str = address.split(":")
    return host, int(port_str)
