"""Full-duplex Alice client for encrypted real-time chat.

Alice performs BB84 key generation once during session establishment. After that
both Alice and Bob reuse the derived AES-256 session key for all chat messages.
Sending and receiving run in separate threads, so either side can type at any
time while incoming messages are decrypted live.
"""

from __future__ import annotations

import argparse
import threading
import time
from pathlib import Path

from aes_decryption import decrypt_message_payload
from aes_encryption import encrypt_message_details
from bb84_protocol import encode_qubits, generate_alice_bases, generate_alice_bits
from key_generation import generate_aes256_key, generate_aes256_key_hex, sift_key_details
from socket_utils import (
    CLIENT_HOST,
    PORT,
    close_socket,
    connect_to_server,
    receive_data,
    send_data,
)
from utils import (
    Fore,
    bases_to_string,
    bits_to_string,
    current_timestamp,
    key_fingerprint,
    log_divider,
    log_event,
    reset_log_file,
)


PROJECT_DIR = Path(__file__).resolve().parent
ALICE_LOG = PROJECT_DIR / "outputs" / "alice_logs.txt"


def run_alice(host: str, port: int, num_qubits: int, delay: float) -> None:
    """Connect to Bob, establish one BB84 session key, and start duplex chat."""

    reset_log_file(ALICE_LOG, "Alice Full Duplex Chat Log")
    log_divider("ALICE FULL DUPLEX SECURE CHAT", Fore.CYAN, ALICE_LOG, delay)

    client_socket = None
    stop_event = threading.Event()
    send_lock = threading.Lock()

    try:
        log_event("ALICE", f"Connecting to Bob at {host}:{port}...", Fore.YELLOW, ALICE_LOG, delay)
        client_socket = connect_to_server(host, port)
        log_event("ALICE", "Connected to Bob", Fore.GREEN, ALICE_LOG, delay)

        aes_key, aes_key_hex = _establish_session_key(client_socket, num_qubits, delay)

        log_divider("FULL DUPLEX CHAT STARTED", Fore.GREEN, ALICE_LOG, delay)
        log_event("ALICE", "Type a message anytime. Type 'exit' to close.", Fore.CYAN, ALICE_LOG)

        receiver = threading.Thread(
            target=_receive_loop,
            args=(client_socket, aes_key, stop_event),
            daemon=False,
        )
        sender = threading.Thread(
            target=_send_loop,
            args=(client_socket, aes_key, aes_key_hex, stop_event, send_lock),
            daemon=True,
        )

        receiver.start()
        sender.start()

        while not stop_event.is_set():
            time.sleep(0.2)

        close_socket(client_socket)
        receiver.join(timeout=2)

    except ConnectionRefusedError as exc:
        log_event("ALICE", str(exc), Fore.RED, ALICE_LOG)
        raise SystemExit(1) from exc
    except KeyboardInterrupt:
        log_event("ALICE", "Interrupted by user. Closing chat.", Fore.YELLOW, ALICE_LOG)
        stop_event.set()
    finally:
        close_socket(client_socket)


def _establish_session_key(client_socket, num_qubits: int, delay: float) -> tuple[bytes, str]:
    """Run Alice's side of the one-time BB84 session handshake."""

    log_divider("SESSION BB84 KEY DISTRIBUTION STARTED", Fore.MAGENTA, ALICE_LOG, delay)

    log_event("ALICE", "Generating random bits...", Fore.CYAN, ALICE_LOG, delay)
    alice_bits = generate_alice_bits(num_qubits)
    log_event("ALICE", bits_to_string(alice_bits), Fore.WHITE, ALICE_LOG, delay)

    log_event("ALICE", "Generating quantum bases using quantum walk...", Fore.CYAN, ALICE_LOG, delay)
    alice_bases = generate_alice_bases(num_qubits)
    log_event("ALICE", bases_to_string(alice_bases), Fore.WHITE, ALICE_LOG, delay)

    log_event("ALICE", "Encoding qubits with BB84 rules...", Fore.CYAN, ALICE_LOG, delay)
    encoded_qubits = encode_qubits(alice_bits, alice_bases)
    log_event("ALICE", f"{len(encoded_qubits)} qubits encoded.", Fore.GREEN, ALICE_LOG, delay)

    send_data(
        client_socket,
        {
            "type": "BB84_INIT",
            "sender": "Alice",
            "timestamp": current_timestamp(),
            "num_qubits": num_qubits,
            "alice_bits": alice_bits,
            "alice_bases": alice_bases,
            "note": "Educational BB84 simulation packet, not a real quantum channel.",
        },
    )

    log_event("ALICE", "Waiting for Bob bases and measurements...", Fore.CYAN, ALICE_LOG, delay)
    response = receive_data(client_socket)
    _validate_bb84_response(response)

    bob_bases = response["bob_bases"]
    bob_results = response["bob_results"]

    log_event("ALICE", "Bob Bases:", Fore.CYAN, ALICE_LOG, delay)
    log_event("ALICE", bases_to_string(bob_bases), Fore.WHITE, ALICE_LOG, delay)
    log_event("ALICE", "Bob Results:", Fore.CYAN, ALICE_LOG, delay)
    log_event("ALICE", bits_to_string(bob_results), Fore.WHITE, ALICE_LOG, delay)

    sifted = sift_key_details(alice_bits, alice_bases, bob_bases, bob_results)
    if not bool(sifted["keys_match"]):
        raise RuntimeError("BB84 key mismatch detected. Session aborted.")

    shared_key = str(sifted["shared_key"])
    log_event("ALICE", "Generating shared session key...", Fore.CYAN, ALICE_LOG, delay)
    log_event("ALICE", shared_key, Fore.WHITE, ALICE_LOG, delay)
    log_event(
        "ALICE",
        f"Session key match percentage: {(1 - float(sifted['qber'])) * 100:.2f}%",
        Fore.GREEN,
        ALICE_LOG,
        delay,
    )

    aes_key = generate_aes256_key(shared_key)
    aes_key_hex = generate_aes256_key_hex(shared_key)
    log_event("ALICE", "AES-256 session key generated using SHA-256.", Fore.CYAN, ALICE_LOG, delay)
    log_event("ALICE", aes_key_hex, Fore.WHITE, ALICE_LOG, delay)
    log_event("ALICE", f"Session key fingerprint: {key_fingerprint(aes_key_hex)}", Fore.GREEN, ALICE_LOG, delay)

    return aes_key, aes_key_hex


def _send_loop(client_socket, aes_key: bytes, aes_key_hex: str, stop_event: threading.Event, send_lock: threading.Lock) -> None:
    """Continuously read Alice input, encrypt it, and send it to Bob."""

    message_id = 1

    while not stop_event.is_set():
        try:
            plaintext = input("\n[ALICE] Message: ").strip()
        except EOFError:
            plaintext = "exit"

        if not plaintext:
            log_event("ALICE", "Message cannot be empty.", Fore.RED, ALICE_LOG)
            continue

        if plaintext.lower() == "exit":
            _send_exit(client_socket, send_lock)
            log_event("ALICE", "Exit command sent. Closing chat.", Fore.YELLOW, ALICE_LOG)
            stop_event.set()
            break

        try:
            encrypted = encrypt_message_details(plaintext, aes_key)
            packet = {
                "type": "CHAT_MESSAGE",
                "sender": "Alice",
                "timestamp": current_timestamp(),
                "message_id": message_id,
                "algorithm": "AES-256-CBC",
                "ciphertext": encrypted["ciphertext"],
                "iv": encrypted["iv"],
                "key_fingerprint": key_fingerprint(aes_key_hex),
            }

            log_divider("ALICE AES-256 ENCRYPTION", Fore.MAGENTA, ALICE_LOG)
            log_event("ALICE", f"Plaintext: {plaintext}", Fore.CYAN, ALICE_LOG)
            log_event("ALICE", f"Ciphertext: {encrypted['ciphertext']}", Fore.WHITE, ALICE_LOG)
            log_event("ALICE", "Sending encrypted packet to Bob...", Fore.YELLOW, ALICE_LOG)

            with send_lock:
                send_data(client_socket, packet)

            log_event("ALICE", "Encrypted message sent.", Fore.GREEN, ALICE_LOG)
            message_id += 1

        except (ConnectionError, ValueError, RuntimeError) as exc:
            log_event("ALICE", f"Send error: {exc}", Fore.RED, ALICE_LOG)
            stop_event.set()
            break


def _receive_loop(client_socket, aes_key: bytes, stop_event: threading.Event) -> None:
    """Continuously receive Bob packets and decrypt chat messages."""

    while not stop_event.is_set():
        try:
            packet = receive_data(client_socket)
        except ConnectionError as exc:
            if not stop_event.is_set():
                log_event("ALICE", f"Connection closed: {exc}", Fore.YELLOW, ALICE_LOG)
            stop_event.set()
            break
        except ValueError as exc:
            log_event("ALICE", f"Invalid packet: {exc}", Fore.RED, ALICE_LOG)
            continue

        packet_type = packet.get("type")

        if packet_type == "EXIT":
            log_event("ALICE", "Bob closed the secure chat.", Fore.YELLOW, ALICE_LOG)
            stop_event.set()
            break

        if packet_type != "CHAT_MESSAGE":
            log_event("ALICE", f"Ignoring unexpected packet type: {packet_type}", Fore.RED, ALICE_LOG)
            continue

        try:
            plaintext = decrypt_message_payload(
                str(packet["ciphertext"]),
                str(packet["iv"]),
                aes_key,
            )
            log_divider("INCOMING MESSAGE FROM BOB", Fore.GREEN, ALICE_LOG)
            log_event("ALICE", f"Ciphertext received: {packet['ciphertext']}", Fore.WHITE, ALICE_LOG)
            log_event("ALICE", f"Bob: {plaintext}", Fore.GREEN, ALICE_LOG)
        except (KeyError, ValueError, RuntimeError) as exc:
            log_event("ALICE", f"Decryption failure: {exc}", Fore.RED, ALICE_LOG)


def _send_exit(client_socket, send_lock: threading.Lock) -> None:
    """Send a clean exit packet."""

    with send_lock:
        send_data(
            client_socket,
            {
                "type": "EXIT",
                "sender": "Alice",
                "timestamp": current_timestamp(),
                "message": "Alice closed the secure chat.",
            },
        )


def _validate_bb84_response(response: dict[str, object]) -> None:
    """Validate Bob's one-time BB84 response packet."""

    if response.get("type") != "BB84_RESPONSE":
        raise ValueError("Unexpected packet received from Bob during BB84 setup.")
    if response.get("status") != "OK":
        raise RuntimeError(str(response.get("error", "Bob reported a BB84 error.")))
    if not isinstance(response.get("bob_bases"), list):
        raise ValueError("Bob response is missing bob_bases.")
    if not isinstance(response.get("bob_results"), list):
        raise ValueError("Bob response is missing bob_results.")


def parse_arguments() -> argparse.Namespace:
    """Parse Alice client command-line arguments."""

    parser = argparse.ArgumentParser(description="Full-duplex Alice TCP client")
    parser.add_argument("--host", default=CLIENT_HOST, help="Bob server IP address.")
    parser.add_argument("--port", type=int, default=PORT, help="Bob server TCP port.")
    parser.add_argument("--qubits", type=int, default=64, help="Number of BB84 qubits for session setup.")
    parser.add_argument("--fast", action="store_true", help="Disable artificial demo delays.")
    return parser.parse_args()


def main() -> None:
    """Start Alice's full-duplex chat."""

    args = parse_arguments()
    delay = 0.0 if args.fast else 0.35
    run_alice(args.host, args.port, args.qubits, delay)


if __name__ == "__main__":
    main()
