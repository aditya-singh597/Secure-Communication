"""Reusable TCP socket helpers for Alice and Bob.

Socket notes for viva:
    - A socket is an endpoint for network communication.
    - TCP provides reliable ordered byte delivery.
    - socket.AF_INET means IPv4 addressing.
    - socket.SOCK_STREAM means TCP stream sockets.
    - A port identifies the application service on a device.
    - 127.0.0.1 is localhost, meaning the same computer.
    - 0.0.0.0 on Bob means listen on all available network interfaces.
"""

from __future__ import annotations

import json
import socket
from typing import Any


PORT = 9999
SERVER_HOST = "0.0.0.0"
CLIENT_HOST = "127.0.0.1"
HEADER_SIZE = 4
MAX_JSON_BYTES = 10_000_000


def start_server(host: str = SERVER_HOST, port: int = PORT) -> socket.socket:
    """Create, bind, and listen with a TCP server socket for Bob."""

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((host, port))
    server_socket.listen(1)
    return server_socket


def accept_connection(server_socket: socket.socket) -> tuple[socket.socket, tuple[str, int]]:
    """Wait until Alice connects to Bob's server socket."""

    return server_socket.accept()


def connect_to_server(
    host: str = CLIENT_HOST,
    port: int = PORT,
    timeout: float = 15.0,
) -> socket.socket:
    """Connect Alice's TCP client socket to Bob."""

    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.settimeout(timeout)

    try:
        client_socket.connect((host, port))
        client_socket.settimeout(None)
        return client_socket
    except ConnectionRefusedError as exc:
        client_socket.close()
        raise ConnectionRefusedError(
            f"Could not connect to Bob at {host}:{port}. Start bob.py first."
        ) from exc
    except OSError:
        client_socket.close()
        raise


def send_data(sock: socket.socket, data: dict[str, Any]) -> None:
    """Send one JSON object using a 4-byte length prefix.

    TCP is a stream, so one send call is not guaranteed to equal one receive
    call. A length prefix lets the receiver know exactly how many bytes belong
    to this JSON message.
    """

    try:
        json_bytes = json.dumps(data).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("Data must be JSON serializable.") from exc

    if len(json_bytes) > MAX_JSON_BYTES:
        raise ValueError("JSON message is too large.")

    header = len(json_bytes).to_bytes(HEADER_SIZE, byteorder="big")

    try:
        sock.sendall(header + json_bytes)
    except OSError as exc:
        raise ConnectionError("Failed to send data. The socket may be closed.") from exc


def receive_data(sock: socket.socket) -> dict[str, Any]:
    """Receive one length-prefixed JSON object."""

    header = _receive_exact(sock, HEADER_SIZE)
    message_length = int.from_bytes(header, byteorder="big")

    if message_length <= 0 or message_length > MAX_JSON_BYTES:
        raise ValueError("Invalid incoming JSON message length.")

    payload = _receive_exact(sock, message_length)

    try:
        decoded = json.loads(payload.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON received from the socket.") from exc

    if not isinstance(decoded, dict):
        raise ValueError("Incoming JSON message must be an object.")

    return decoded


def close_socket(sock: socket.socket | None) -> None:
    """Close a socket quietly."""

    if sock is None:
        return

    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    finally:
        sock.close()


def _receive_exact(sock: socket.socket, total_bytes: int) -> bytes:
    """Read exactly total_bytes from a TCP stream."""

    chunks: list[bytes] = []
    remaining = total_bytes

    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except OSError as exc:
            raise ConnectionError("Socket receive failed.") from exc

        if chunk == b"":
            raise ConnectionError("Socket connection closed unexpectedly.")

        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)
