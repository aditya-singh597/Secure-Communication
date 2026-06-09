"""Full-duplex Bob server for encrypted real-time chat.

Bob performs BB84 key generation once during session establishment. After that
both Bob and Alice reuse the derived AES-256 session key for all chat messages.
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
from bb84_protocol import encode_qubits, generate_bob_bases, measure_qubits
from key_generation import generate_aes256_key, generate_aes256_key_hex, sift_key_details
from socket_utils import (
    PORT,
    SERVER_HOST,
    accept_connection,
    close_socket,
    receive_data,
    send_data,
    start_server,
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
BOB_LOG = PROJECT_DIR / "outputs" / "bob_logs.txt"


def run_bob(host: str, port: int, delay: float) -> None:
    """Accept Alice, establish one BB84 session key, and start duplex chat."""

    reset_log_file(BOB_LOG, "Bob Full Duplex Chat Log")
    log_divider("BOB FULL DUPLEX SECURE CHAT", Fore.CYAN, BOB_LOG, delay)

    server_socket = None
    connection = None
    stop_event = threading.Event()
    send_lock = threading.Lock()

    try:
        server_socket = start_server(host, port)
        log_event("BOB", f"Server listening on {host}:{port}", Fore.GREEN, BOB_LOG, delay)
        log_event("BOB", "Waiting for Alice...", Fore.YELLOW, BOB_LOG, delay)

        connection, address = accept_connection(server_socket)
        log_event("BOB", f"Alice connected from {address[0]}:{address[1]}", Fore.GREEN, BOB_LOG, delay)

        aes_key, aes_key_hex = _establish_session_key(connection, delay)

        log_divider("FULL DUPLEX CHAT STARTED", Fore.GREEN, BOB_LOG, delay)
        log_event("BOB", "Type a message anytime. Type 'exit' to close.", Fore.CYAN, BOB_LOG)

        receiver = threading.Thread(
            target=_receive_loop,
            args=(connection, aes_key, stop_event),
            daemon=False,
        )
        sender = threading.Thread(
            target=_send_loop,
            args=(connection, aes_key, aes_key_hex, stop_event, send_lock),
            daemon=True,
        )

        receiver.start()
        sender.start()

        while not stop_event.is_set():
            time.sleep(0.2)

        close_socket(connection)
        receiver.join(timeout=2)

    except KeyboardInterrupt:
        log_event("BOB", "Interrupted by user. Server closing.", Fore.YELLOW, BOB_LOG)
        stop_event.set()
    finally:
        close_socket(connection)
        close_socket(server_socket)


def _establish_session_key(connection, delay: float) -> tuple[bytes, str]:
    """Run Bob's side of the one-time BB84 session handshake."""

    log_divider("SESSION BB84 KEY DISTRIBUTION STARTED", Fore.MAGENTA, BOB_LOG, delay)
    init_packet = receive_data(connection)
    _validate_bb84_init(init_packet)

    alice_bits = [int(bit) for bit in init_packet["alice_bits"]]
    alice_bases = [str(basis) for basis in init_packet["alice_bases"]]
    num_qubits = len(alice_bits)

    log_event("BOB", "Received Alice quantum-channel simulation packet.", Fore.CYAN, BOB_LOG, delay)
    log_event("BOB", "Alice Bits:", Fore.CYAN, BOB_LOG, delay)
    log_event("BOB", bits_to_string(alice_bits), Fore.WHITE, BOB_LOG, delay)
    log_event("BOB", "Alice Bases:", Fore.CYAN, BOB_LOG, delay)
    log_event("BOB", bases_to_string(alice_bases), Fore.WHITE, BOB_LOG, delay)

    log_event("BOB", "Generating quantum bases...", Fore.CYAN, BOB_LOG, delay)
    bob_bases = generate_bob_bases(num_qubits)
    log_event("BOB", bases_to_string(bob_bases), Fore.WHITE, BOB_LOG, delay)

    log_event("BOB", "Measuring received qubits...", Fore.CYAN, BOB_LOG, delay)
    qubits = encode_qubits(alice_bits, alice_bases)
    bob_results = measure_qubits(qubits, bob_bases)
    log_event("BOB", bits_to_string(bob_results), Fore.WHITE, BOB_LOG, delay)

    log_event("BOB", "Performing basis comparison and sifting...", Fore.CYAN, BOB_LOG, delay)
    sifted = sift_key_details(alice_bits, alice_bases, bob_bases, bob_results)
    if not bool(sifted["keys_match"]):
        raise RuntimeError("BB84 key mismatch detected. Session aborted.")

    shared_key = str(sifted["shared_key"])
    log_event("BOB", "Generating shared session key...", Fore.CYAN, BOB_LOG, delay)
    log_event("BOB", shared_key, Fore.WHITE, BOB_LOG, delay)
    log_event(
        "BOB",
        f"Session key match percentage: {(1 - float(sifted['qber'])) * 100:.2f}%",
        Fore.GREEN,
        BOB_LOG,
        delay,
    )
    log_event(
        "BOB",
        f"Matching bases: {sifted['match_count']} | Discarded bases: {sifted['mismatch_count']}",
        Fore.GREEN,
        BOB_LOG,
        delay,
    )

    aes_key = generate_aes256_key(shared_key)
    aes_key_hex = generate_aes256_key_hex(shared_key)
    log_event("BOB", "AES-256 session key generated using SHA-256.", Fore.CYAN, BOB_LOG, delay)
    log_event("BOB", aes_key_hex, Fore.WHITE, BOB_LOG, delay)
    log_event("BOB", f"Session key fingerprint: {key_fingerprint(aes_key_hex)}", Fore.GREEN, BOB_LOG, delay)

    send_data(
        connection,
        {
            "type": "BB84_RESPONSE",
            "sender": "Bob",
            "timestamp": current_timestamp(),
            "status": "OK",
            "bob_bases": bob_bases,
            "bob_results": bob_results,
            "match_count": sifted["match_count"],
            "mismatch_count": sifted["mismatch_count"],
            "qber": sifted["qber"],
            "key_fingerprint": key_fingerprint(aes_key_hex),
        },
    )

    return aes_key, aes_key_hex


def _send_loop(connection, aes_key: bytes, aes_key_hex: str, stop_event: threading.Event, send_lock: threading.Lock) -> None:
    """Continuously read Bob input, encrypt it, and send it to Alice."""

    message_id = 1

    while not stop_event.is_set():
        try:
            plaintext = input("\n[BOB] Message: ").strip()
        except EOFError:
            plaintext = "exit"

        if not plaintext:
            log_event("BOB", "Message cannot be empty.", Fore.RED, BOB_LOG)
            continue

        if plaintext.lower() == "exit":
            _send_exit(connection, send_lock)
            log_event("BOB", "Exit command sent. Closing chat.", Fore.YELLOW, BOB_LOG)
            stop_event.set()
            break

        try:
            encrypted = encrypt_message_details(plaintext, aes_key)
            packet = {
                "type": "CHAT_MESSAGE",
                "sender": "Bob",
                "timestamp": current_timestamp(),
                "message_id": message_id,
                "algorithm": "AES-256-CBC",
                "ciphertext": encrypted["ciphertext"],
                "iv": encrypted["iv"],
                "key_fingerprint": key_fingerprint(aes_key_hex),
            }

            log_divider("BOB AES-256 ENCRYPTION", Fore.MAGENTA, BOB_LOG)
            log_event("BOB", f"Plaintext: {plaintext}", Fore.CYAN, BOB_LOG)
            log_event("BOB", f"Ciphertext: {encrypted['ciphertext']}", Fore.WHITE, BOB_LOG)
            log_event("BOB", "Sending encrypted packet to Alice...", Fore.YELLOW, BOB_LOG)

            with send_lock:
                send_data(connection, packet)

            log_event("BOB", "Encrypted message sent.", Fore.GREEN, BOB_LOG)
            message_id += 1

        except (ConnectionError, ValueError, RuntimeError) as exc:
            log_event("BOB", f"Send error: {exc}", Fore.RED, BOB_LOG)
            stop_event.set()
            break


def _receive_loop(connection, aes_key: bytes, stop_event: threading.Event) -> None:
    """Continuously receive Alice packets and decrypt chat messages."""

    while not stop_event.is_set():
        try:
            packet = receive_data(connection)
        except ConnectionError as exc:
            if not stop_event.is_set():
                log_event("BOB", f"Connection closed: {exc}", Fore.YELLOW, BOB_LOG)
            stop_event.set()
            break
        except ValueError as exc:
            log_event("BOB", f"Invalid packet: {exc}", Fore.RED, BOB_LOG)
            continue

        packet_type = packet.get("type")

        if packet_type == "EXIT":
            log_event("BOB", "Alice closed the secure chat.", Fore.YELLOW, BOB_LOG)
            stop_event.set()
            break

        if packet_type != "CHAT_MESSAGE":
            log_event("BOB", f"Ignoring unexpected packet type: {packet_type}", Fore.RED, BOB_LOG)
            continue

        try:
            plaintext = decrypt_message_payload(
                str(packet["ciphertext"]),
                str(packet["iv"]),
                aes_key,
            )
            log_divider("INCOMING MESSAGE FROM ALICE", Fore.GREEN, BOB_LOG)
            log_event("BOB", f"Ciphertext received: {packet['ciphertext']}", Fore.WHITE, BOB_LOG)
            log_event("BOB", f"Alice: {plaintext}", Fore.GREEN, BOB_LOG)
        except (KeyError, ValueError, RuntimeError) as exc:
            log_event("BOB", f"Decryption failure: {exc}", Fore.RED, BOB_LOG)


def _send_exit(connection, send_lock: threading.Lock) -> None:
    """Send a clean exit packet."""

    with send_lock:
        send_data(
            connection,
            {
                "type": "EXIT",
                "sender": "Bob",
                "timestamp": current_timestamp(),
                "message": "Bob closed the secure chat.",
            },
        )


def _validate_bb84_init(packet: dict[str, object]) -> None:
    """Validate Alice's one-time BB84 setup packet."""

    if packet.get("type") != "BB84_INIT":
        raise ValueError("Expected a BB84_INIT packet from Alice.")
    if not isinstance(packet.get("alice_bits"), list):
        raise ValueError("BB84_INIT packet is missing alice_bits.")
    if not isinstance(packet.get("alice_bases"), list):
        raise ValueError("BB84_INIT packet is missing alice_bases.")
    if len(packet["alice_bits"]) != len(packet["alice_bases"]):
        raise ValueError("Alice bits and bases have different lengths.")


def parse_arguments() -> argparse.Namespace:
    """Parse Bob server command-line arguments."""

    parser = argparse.ArgumentParser(description="Full-duplex Bob TCP server")
    parser.add_argument("--host", default=SERVER_HOST, help="Host/IP address to bind.")
    parser.add_argument("--port", type=int, default=PORT, help="TCP port to listen on.")
    parser.add_argument("--fast", action="store_true", help="Disable artificial demo delays.")
    return parser.parse_args()


def main() -> None:
    """Start Bob's full-duplex chat."""

    args = parse_arguments()
    delay = 0.0 if args.fast else 0.35
    run_bob(args.host, args.port, delay)


if __name__ == "__main__":
    main()
