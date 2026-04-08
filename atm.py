import json
import socket
import sys
import time

from config import HOST, PORT, PSK
from crypto_utils import (
    b64d,
    b64e,
    create_handshake_proof,
    decrypt_and_verify,
    derive_enc_and_mac_keys,
    derive_master_secret,
    encrypt_and_mac,
    verify_handshake_proof,
)
from protocol_utils import recv_framed_json, send_framed_json


def tamper_payload(payload: dict) -> dict:
    tampered = dict(payload)
    original_hmac = tampered["hmac"]
    replacement = "A" if original_hmac[0] != "A" else "B"
    tampered["hmac"] = replacement + original_hmac[1:]
    return tampered


def establish_secure_channel(sock):
    import os

    client_nonce = os.urandom(16)
    hello = {
        "type": "hello",
        "nonce": b64e(client_nonce),
    }
    send_framed_json(sock, hello)

    server_hello = recv_framed_json(sock)
    if server_hello is None or server_hello.get("type") != "server_hello":
        raise ValueError("Invalid server hello.")

    server_nonce = b64d(server_hello["nonce"])
    server_proof = b64d(server_hello["server_proof"])

    if not verify_handshake_proof(PSK, client_nonce, server_nonce, "server", server_proof):
        raise ValueError("Server proof verification failed.")

    client_proof = create_handshake_proof(PSK, client_nonce, server_nonce, "client")
    send_framed_json(
        sock,
        {
            "type": "client_proof",
            "proof": b64e(client_proof),
        },
    )

    master_secret = derive_master_secret(PSK, client_nonce, server_nonce)
    return derive_enc_and_mac_keys(master_secret)


def send_secure_request(sock, enc_key, mac_key, req: dict, tamper=False):
    req_plain = json.dumps(req).encode()
    payload = encrypt_and_mac(enc_key, mac_key, req_plain)

    if tamper:
        payload = tamper_payload(payload)

    send_framed_json(sock, payload)


def receive_secure_response(sock, enc_key, mac_key):
    incoming = recv_framed_json(sock)
    if incoming is None:
        return None

    plaintext = decrypt_and_verify(enc_key, mac_key, incoming)
    return json.loads(plaintext.decode())


def main():
    args = sys.argv[1:]
    tamper_next = False
    label = "ATM"

    for arg in args:
        if arg == "--tamper-next":
            tamper_next = True
        else:
            label = arg

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print(f"[{label}] Connected to bank server at {HOST}:{PORT}")

    enc_key, mac_key = establish_secure_channel(sock)
    print(f"[{label}] Secure channel established.")

    logged_in = False
    session_id = None
    next_seq = 1

    try:
        while True:
            if not logged_in:
                print(f"\n--- {label} Menu (Not Logged In) ---")
                print("1) Register")
                print("2) Login")
                print("3) Quit")
                choice = input("Select an option: ").strip()

                if choice == "3":
                    break

                if choice == "1":
                    username = input("Username: ").strip()
                    password = input("Password: ")
                    req = {
                        "cmd": "register",
                        "username": username,
                        "password": password,
                    }

                elif choice == "2":
                    username = input("Username: ").strip()
                    password = input("Password: ")
                    req = {
                        "cmd": "login",
                        "username": username,
                        "password": password,
                    }
                else:
                    print(f"[{label}] Invalid choice.")
                    continue

                send_secure_request(sock, enc_key, mac_key, req)
                resp = receive_secure_response(sock, enc_key, mac_key)

                if resp is None:
                    print(f"[{label}] Server closed connection.")
                    break

                print(f"[{label}][Server Response] {resp}")

                if resp.get("status") == "ok" and req["cmd"] == "login":
                    logged_in = True
                    session_id = resp["session_id"]
                    next_seq = 1

            else:
                print(f"\n--- {label} Menu (Logged In) ---")
                print("1) Deposit")
                print("2) Withdraw")
                print("3) Balance")
                print("4) Logout")
                print("5) Quit")
                choice = input("Select an option: ").strip()

                if choice == "5":
                    break

                base_req = {
                    "session_id": session_id,
                    "seq": next_seq,
                    "timestamp": int(time.time()),
                }

                if choice == "1":
                    amount = input("Amount to deposit: ").strip()
                    req = {
                        **base_req,
                        "cmd": "deposit",
                        "amount": amount,
                    }

                elif choice == "2":
                    amount = input("Amount to withdraw: ").strip()
                    req = {
                        **base_req,
                        "cmd": "withdraw",
                        "amount": amount,
                    }

                elif choice == "3":
                    req = {
                        **base_req,
                        "cmd": "balance",
                    }

                elif choice == "4":
                    req = {
                        **base_req,
                        "cmd": "logout",
                    }

                else:
                    print(f"[{label}] Invalid choice.")
                    continue

                use_tamper = tamper_next
                if tamper_next:
                    print(f"[{label}] Tamper-test mode enabled: next protected request will be modified.")
                    tamper_next = False

                send_secure_request(sock, enc_key, mac_key, req, tamper=use_tamper)
                next_seq += 1

                try:
                    resp = receive_secure_response(sock, enc_key, mac_key)
                except Exception as e:
                    print(f"[{label}] Secure response failed: {e}")
                    print(f"[{label}] Connection likely closed because the message was tampered with.")
                    break

                if resp is None:
                    print(f"[{label}] Server closed connection.")
                    break

                print(f"[{label}][Server Response] {resp}")

                if req["cmd"] == "logout" and resp.get("status") == "ok":
                    logged_in = False
                    session_id = None
                    next_seq = 1

    finally:
        sock.close()
        print(f"[{label}] Exiting.")


if __name__ == "__main__":
    main()