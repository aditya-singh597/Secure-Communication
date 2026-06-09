# Secure Data Encryption Using AES-256 and Quantum Techniques

This project demonstrates a real-time distributed secure communication system using Python TCP sockets, BB84 Quantum Key Distribution simulation, quantum-walk-based random basis generation, and AES-256 encryption.

Bob runs as the server on one terminal or device. Alice runs as the client on another terminal or device. They perform BB84 key generation once during session setup, derive one AES-256 session key, and then both sides can send and receive encrypted messages at the same time using Python threads.

## New Architecture

```text
Alice Device / Terminal                      Bob Device / Terminal
------------------------                     ----------------------
alice.py                                     bob.py
TCP client                                   TCP server
One-time BB84 setup                ----->     Generates Bob bases
Derives AES-256 session key        <-----    Sends Bob bases/results
Send thread encrypts messages      <---->    Send thread encrypts messages
Receive thread decrypts live       <---->    Receive thread decrypts live
```

Bob is the server because he waits for incoming communication. Alice is the client because she initiates the connection.

## Project Structure

```text
Project/
|-- alice.py
|-- bob.py
|-- quantum_walk.py
|-- bb84_protocol.py
|-- key_generation.py
|-- aes_encryption.py
|-- aes_decryption.py
|-- socket_utils.py
|-- utils.py
|-- main.py
|-- app.py
|-- requirements.txt
|-- README.md
`-- outputs/
```

## Technologies Used

- Python 3.10+
- Python sockets with `socket.AF_INET` and `socket.SOCK_STREAM`
- Qiskit and qiskit-aer
- PyCryptodome
- NumPy
- Matplotlib
- Streamlit
- Colorama
- JSON, hashlib, base64, and datetime from the Python standard library

## Concepts Used

- Client-server socket programming
- Full-duplex communication with Python threading
- TCP communication
- JSON packet transfer
- Quantum Walk based random basis generation
- Hadamard gate and superposition
- BB84 Quantum Key Distribution
- Basis matching and sifting
- SHA-256 key derivation
- AES-256 CBC encryption
- Random IV generation
- PKCS7 padding

## Socket Programming Explanation

The upgraded system uses TCP sockets.

- `socket.AF_INET` means IPv4 networking.
- `socket.SOCK_STREAM` means TCP.
- `127.0.0.1` means localhost, used when Alice and Bob run on the same computer.
- `0.0.0.0` means Bob listens on all network interfaces.
- Port `9999` identifies the secure communication service.
- JSON packets are sent with a 4-byte length prefix so complete messages are received reliably.

## Message Transfer Format

Alice sends encrypted data as JSON:

```json
{
    "type": "ENCRYPTED_MESSAGE",
    "sender": "Alice",
    "timestamp": "2026-05-28T10:30:00",
    "algorithm": "AES-256-CBC",
    "ciphertext": "...",
    "iv": "...",
    "key_fingerprint": "..."
}
```

The ciphertext and IV are base64 encoded.

## Installation

```bash
cd Project
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Recent Qiskit versions keep the Aer simulator in the separate `qiskit-aer` package, so it is included in `requirements.txt`.

## How to Run on One Computer

Open two terminals in the `Project` folder.

STEP 1: Run Bob server

```bash
python bob.py
```

STEP 2: Run Alice client

```bash
python alice.py
```

After the one-time BB84 handshake, both terminals will prompt for runtime messages:

```text
[ALICE] Message:
[BOB] Message:
```

Type any message, press Enter, and type `exit` on either terminal when finished. Both sides have a send thread and receive thread, so Alice and Bob can type while incoming messages are decrypted live.

Fast mode without artificial delays is useful for quick testing:

```bash
python bob.py --fast
python alice.py --fast
```

## LAN / Same WiFi Setup

Use this when Alice and Bob are on two different devices connected to the same WiFi.

1. On Bob's device, find the local IP address.

Windows:

```bash
ipconfig
```

Look for the IPv4 address, for example `192.168.1.25`.

2. On Bob's device, start the server:

```bash
python bob.py
```

3. On Alice's device, connect to Bob's IP:

```bash
python alice.py --host 192.168.1.25
```

If the connection fails, check that both devices are on the same WiFi, port `9999` is allowed by the firewall, and Bob is running before Alice.

## Distributed Workflow

1. Bob starts the TCP server and waits for Alice.
2. Alice connects to Bob.
3. Alice generates random bits and quantum bases once.
4. Alice sends an educational BB84 simulation packet to Bob.
5. Bob generates his own random bases.
6. Bob measures the simulated qubits.
7. Bob performs basis comparison and sifting.
8. Alice and Bob derive the same shared secret key.
9. SHA-256 converts the shared key into a 256-bit AES session key.
10. Alice starts a send thread and receive thread.
11. Bob starts a send thread and receive thread.
12. Either side can type a message at any time.
13. Each message is encrypted with AES-256 CBC using a fresh IV.
14. The peer decrypts and displays the plaintext live.
15. If either side types `exit`, an exit packet is sent and both programs close cleanly.

## Terminal Output

Alice and Bob both display:

- One-time BB84 setup
- Shared session key generation
- AES-256 session key
- Outgoing plaintext and ciphertext
- Incoming ciphertext
- Recovered plaintext
- Exit and disconnect events

## Logs

Each run creates logs:

- `outputs/alice_logs.txt`
- `outputs/bob_logs.txt`

The logs contain timestamps, communication events, generated keys, ciphertext, and decryption status.

## Original Single-Terminal Demo

The original workflow is still available:

```bash
python main.py
```

The Streamlit GUI is still available:

```bash
streamlit run app.py
```

## Output Screenshots

Add screenshots here after running:

- Bob waiting for Alice
- Alice connected to Bob
- BB84 key distribution logs
- AES encryption packet
- Full-duplex send/receive terminals
- Incoming decrypted messages on both sides
- Streamlit GUI if used

## Applications

- Banking security
- Military communication
- Healthcare data protection
- Government communication
- Secure cloud transmission
- Secure messaging systems
- Quantum-safe cybersecurity education

## Advantages

- Real-time client-server communication
- High security demonstration
- Quantum-safe communication model
- Strong randomness from quantum measurement
- AES-256 data protection
- Secure key exchange simulation using BB84
- Clear terminal visualization for viva presentation

## Future Scope

- Real quantum hardware integration
- Quantum internet integration
- Post-quantum cryptography hybrid models
- Advanced eavesdropping detection
- Multi-client Bob server
- Chat-style repeated secure messaging
- GUI dashboard for Alice and Bob
- Network packet visualization

## Viva Notes

- BB84 is used to generate a shared secret key, not to encrypt the message directly.
- The Hadamard gate creates superposition, which produces quantum randomness after measurement.
- Basis matching allows Alice and Bob to retain only compatible measurement positions.
- Sifting discards mismatched-basis measurements.
- AES-256 encrypts the actual message because it is fast and practical for classical data.
- SHA-256 converts the variable-length BB84 key into a fixed 256-bit AES key.
- The socket layer demonstrates classical communication between two systems.

## Security Note

This is an educational simulation. It does not implement a real optical quantum channel, authenticated classical channel, privacy amplification, or physical eavesdropping analysis. The distributed BB84 packet synchronizes the simulation so both terminals can demonstrate identical shared-key generation.
