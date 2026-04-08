import os
import pickle
import secrets
import signal
import socket
import sys
import threading
import time
from decimal import Decimal, InvalidOperation

from config import (
    ACCOUNTS_FILE,
    AUDIT_KEY,
    AUDIT_LOG_FILE,
    HOST,
    PORT,
    PSK,
    REPLAY_WINDOW_SECONDS,
)
from crypto_utils import (
    b64d,
    b64e,
    create_handshake_proof,
    decrypt_and_verify,
    derive_enc_and_mac_keys,
    derive_master_secret,
    encrypt_and_mac,
    encrypt_audit_line,
    verify_handshake_proof,
)
from protocol_utils import recv_framed_json, send_framed_json
from security_utils import (
    hash_password,
    parse_amount,
    validate_password,
    validate_username,
    verify_password,
)

accounts = {}
accounts_lock = threading.Lock()
audit_lock = threading.Lock()
audit_counter = 0


def load_accounts():
    global accounts

    try:
        with open(ACCOUNTS_FILE, "rb") as f:
            raw_accounts = pickle.load(f)

        migrated = False
        normalized = {}

        for username, record in raw_accounts.items():
            new_record = {}

            # migrate plaintext password records if needed
            if "password_hash" in record and "salt" in record:
                new_record["salt"] = record["salt"]
                new_record["password_hash"] = record["password_hash"]
            elif "password" in record:
                salt_b64, hash_b64 = hash_password(record["password"])
                new_record["salt"] = salt_b64
                new_record["password_hash"] = hash_b64
                migrated = True
            else:
                # skip malformed user record
                continue

            try:
                bal = Decimal(str(record.get("balance", "0.00"))).quantize(Decimal("0.01"))
            except Exception:
                bal = Decimal("0.00")
                migrated = True

            new_record["balance"] = str(bal)
            normalized[username] = new_record

        accounts = normalized
        print(f"[Server] Loaded {len(accounts)} accounts from {ACCOUNTS_FILE}")

        if migrated:
            save_accounts()
            print("[Server] Migrated old account records to hashed-password format.")

    except FileNotFoundError:
        accounts = {}
        print(f"[Server] No accounts file found, starting with empty accounts.")
    except Exception as e:
        accounts = {}
        print(f"[Server] Error loading accounts: {e}")


def save_accounts():
    try:
        with open(ACCOUNTS_FILE, "wb") as f:
            pickle.dump(accounts, f)
        print(f"[Server] Saved {len(accounts)} accounts to {ACCOUNTS_FILE}")
    except Exception as e:
        print(f"[Server] Error saving accounts: {e}")


def init_audit_counter():
    global audit_counter
    try:
        with open(AUDIT_LOG_FILE, "rb") as f:
            audit_counter = sum(1 for _ in f)
    except FileNotFoundError:
        audit_counter = 0
    except Exception:
        audit_counter = 0


def append_to_audit_log(username: str, action: str, status: str, addr, details: str = ""):
    global audit_counter

    if not username:
        username = "UNKNOWN"

    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

    with audit_lock:
        audit_counter += 1
        line = (
            f"#{audit_counter}\t"
            f"user={username}\t"
            f"action={action}\t"
            f"status={status}\t"
            f"addr={addr[0]}:{addr[1]}\t"
            f"time={timestamp}"
        )
        if details:
            line += f"\t{details}"

        encrypted_line = encrypt_audit_line(AUDIT_KEY, line)

        with open(AUDIT_LOG_FILE, "ab") as f_out:
            f_out.write(encrypted_line + b"\n")


def send_secure_response(conn, enc_key, mac_key, response: dict):
    resp_plain = str(response).replace("'", '"').encode()
    resp_enc = encrypt_and_mac(enc_key, mac_key, resp_plain)
    send_framed_json(conn, resp_enc)


def send_secure_response_json(conn, enc_key, mac_key, response: dict):
    import json

    resp_plain = json.dumps(response).encode()
    resp_enc = encrypt_and_mac(enc_key, mac_key, resp_plain)
    send_framed_json(conn, resp_enc)


def receive_secure_request(conn, enc_key, mac_key):
    import json

    incoming = recv_framed_json(conn)
    if incoming is None:
        return None

    plaintext = decrypt_and_verify(enc_key, mac_key, incoming)
    return json.loads(plaintext.decode())


def perform_handshake(conn):
    hello = recv_framed_json(conn)
    if hello is None or hello.get("type") != "hello":
        raise ValueError("Invalid handshake start.")

    client_nonce = b64d(hello["nonce"])

    server_nonce = os.urandom(16)
    server_proof = create_handshake_proof(PSK, client_nonce, server_nonce, "server")

    server_hello = {
        "type": "server_hello",
        "nonce": b64e(server_nonce),
        "server_proof": b64e(server_proof),
    }
    send_framed_json(conn, server_hello)

    client_proof_msg = recv_framed_json(conn)
    if client_proof_msg is None or client_proof_msg.get("type") != "client_proof":
        raise ValueError("Missing client proof.")

    client_proof = b64d(client_proof_msg["proof"])

    if not verify_handshake_proof(PSK, client_nonce, server_nonce, "client", client_proof):
        raise ValueError("Client proof verification failed.")

    master_secret = derive_master_secret(PSK, client_nonce, server_nonce)
    enc_key, mac_key = derive_enc_and_mac_keys(master_secret)
    return enc_key, mac_key


def validate_authenticated_request(req: dict, session_state: dict) -> tuple[bool, str]:
    if not session_state["authenticated"]:
        return False, "Not logged in. Please login first."

    if req.get("session_id") != session_state["session_id"]:
        return False, "Invalid session."

    try:
        seq = int(req["seq"])
        timestamp = int(req["timestamp"])
    except Exception:
        return False, "Missing or invalid replay-protection fields."

    now = int(time.time())
    if abs(now - timestamp) > REPLAY_WINDOW_SECONDS:
        return False, "Request timestamp outside allowed replay window."

    if seq != session_state["expected_seq"]:
        return False, f"Invalid sequence number. Expected {session_state['expected_seq']}."

    session_state["expected_seq"] += 1
    return True, ""


def register_user(req: dict) -> dict:
    username = req.get("username", "").strip()
    password = req.get("password", "")

    valid, msg = validate_username(username)
    if not valid:
        return {"status": "error", "message": msg}

    valid, msg = validate_password(password)
    if not valid:
        return {"status": "error", "message": msg}

    with accounts_lock:
        if username in accounts:
            return {"status": "error", "message": "User already exists."}

        salt_b64, hash_b64 = hash_password(password)
        accounts[username] = {
            "salt": salt_b64,
            "password_hash": hash_b64,
            "balance": "0.00",
        }
        save_accounts()

    return {"status": "ok", "message": "Registered successfully."}


def login_user(req: dict, session_state: dict) -> dict:
    username = req.get("username", "").strip()
    password = req.get("password", "")

    with accounts_lock:
        if username not in accounts:
            return {"status": "error", "message": "Invalid username or password."}

        record = accounts[username]
        if not verify_password(password, record["salt"], record["password_hash"]):
            return {"status": "error", "message": "Invalid username or password."}

    session_id = secrets.token_hex(16)
    session_state["authenticated"] = True
    session_state["username"] = username
    session_state["session_id"] = session_id
    session_state["expected_seq"] = 1

    return {
        "status": "ok",
        "message": "Login successful.",
        "session_id": session_id,
    }


def deposit_user(req: dict, session_state: dict) -> dict:
    username = session_state["username"]

    try:
        amount = parse_amount(req.get("amount"))
    except InvalidOperation:
        return {"status": "error", "message": "Invalid deposit amount."}

    with accounts_lock:
        old_bal = Decimal(accounts[username]["balance"])
        new_bal = (old_bal + amount).quantize(Decimal("0.01"))
        accounts[username]["balance"] = str(new_bal)
        save_accounts()

    return {
        "status": "ok",
        "message": f"Deposited {amount}, new balance = {new_bal}",
        "amount": str(amount),
        "old_balance": str(old_bal),
        "new_balance": str(new_bal),
    }


def withdraw_user(req: dict, session_state: dict) -> dict:
    username = session_state["username"]

    try:
        amount = parse_amount(req.get("amount"))
    except InvalidOperation:
        return {"status": "error", "message": "Invalid withdrawal amount."}

    with accounts_lock:
        old_bal = Decimal(accounts[username]["balance"])

        if old_bal < amount:
            return {
                "status": "error",
                "message": "Insufficient funds.",
                "amount": str(amount),
                "old_balance": str(old_bal),
                "new_balance": str(old_bal),
            }

        new_bal = (old_bal - amount).quantize(Decimal("0.01"))
        accounts[username]["balance"] = str(new_bal)
        save_accounts()

    return {
        "status": "ok",
        "message": f"Withdrew {amount}, new balance = {new_bal}",
        "amount": str(amount),
        "old_balance": str(old_bal),
        "new_balance": str(new_bal),
    }


def balance_user(session_state: dict) -> dict:
    username = session_state["username"]
    with accounts_lock:
        bal = Decimal(accounts[username]["balance"]).quantize(Decimal("0.01"))

    return {
        "status": "ok",
        "message": f"Balance = {bal}",
        "balance": str(bal),
    }


def logout_user(session_state: dict) -> dict:
    username = session_state["username"]

    session_state["authenticated"] = False
    session_state["username"] = None
    session_state["session_id"] = None
    session_state["expected_seq"] = 1

    return {"status": "ok", "message": f"Logout successful for {username}."}


def handle_client(conn, addr):
    session_state = {
        "authenticated": False,
        "username": None,
        "session_id": None,
        "expected_seq": 1,
    }

    try:
        print(f"[Server] Connection from {addr}")
        enc_key, mac_key = perform_handshake(conn)
        print(f"[Server] Secure channel established with {addr}")

        while True:
            try:
                req = receive_secure_request(conn, enc_key, mac_key)
            except Exception as e:
                append_to_audit_log(
                    session_state["username"] or "UNKNOWN",
                    "INVALID_MESSAGE",
                    "FAIL",
                    addr,
                    f"reason={str(e)}",
                )
                print(f"[Server] Secure receive failed from {addr}: {e}")
                break

            if req is None:
                break

            cmd = req.get("cmd")

            if cmd == "register":
                response = register_user(req)
                username = req.get("username", "").strip() or "UNKNOWN"
                append_to_audit_log(username, "REGISTER", response["status"].upper(), addr)

            elif cmd == "login":
                response = login_user(req, session_state)
                username = req.get("username", "").strip() or "UNKNOWN"
                details = ""
                if response["status"] == "ok":
                    details = f"session_id={response['session_id']}"
                append_to_audit_log(username, "LOGIN", response["status"].upper(), addr, details)

            elif cmd in ("deposit", "withdraw", "balance", "logout"):
                valid, msg = validate_authenticated_request(req, session_state)
                if not valid:
                    response = {"status": "error", "message": msg}
                    append_to_audit_log(
                        session_state["username"] or "UNKNOWN",
                        cmd.upper(),
                        "FAIL",
                        addr,
                        f"reason={msg}",
                    )
                    send_secure_response_json(conn, enc_key, mac_key, response)
                    continue

                if cmd == "deposit":
                    response = deposit_user(req, session_state)
                    details = ""
                    if "amount" in response:
                        details = (
                            f"amount={response['amount']}\t"
                            f"old_balance={response['old_balance']}\t"
                            f"new_balance={response['new_balance']}\t"
                            f"session_id={session_state['session_id']}"
                        )
                    append_to_audit_log(
                        session_state["username"],
                        "DEPOSIT",
                        response["status"].upper(),
                        addr,
                        details,
                    )

                elif cmd == "withdraw":
                    response = withdraw_user(req, session_state)
                    details = ""
                    if "amount" in response:
                        details = (
                            f"amount={response['amount']}\t"
                            f"old_balance={response['old_balance']}\t"
                            f"new_balance={response['new_balance']}\t"
                            f"session_id={session_state['session_id']}"
                        )
                    append_to_audit_log(
                        session_state["username"],
                        "WITHDRAW",
                        response["status"].upper(),
                        addr,
                        details,
                    )

                elif cmd == "balance":
                    response = balance_user(session_state)
                    details = (
                        f"balance={response['balance']}\t"
                        f"session_id={session_state['session_id']}"
                    )
                    append_to_audit_log(
                        session_state["username"],
                        "BALANCE",
                        response["status"].upper(),
                        addr,
                        details,
                    )

                else:  # logout
                    username_before_logout = session_state["username"]
                    session_id_before_logout = session_state["session_id"]
                    response = logout_user(session_state)
                    details = f"session_id={session_id_before_logout}"
                    append_to_audit_log(
                        username_before_logout,
                        "LOGOUT",
                        response["status"].upper(),
                        addr,
                        details,
                    )

            else:
                response = {"status": "error", "message": "Unknown command."}
                append_to_audit_log(
                    session_state["username"] or "UNKNOWN",
                    "UNKNOWN_COMMAND",
                    "FAIL",
                    addr,
                    f"cmd={cmd}",
                )

            send_secure_response_json(conn, enc_key, mac_key, response)

    except Exception as e:
        print(f"[Server] Error in client thread {addr}: {e}")
    finally:
        conn.close()
        print(f"[Server] Disconnected {addr}")


def signal_handler(sig, frame):
    print("\n[Server] Shutting down gracefully...")
    save_accounts()
    sys.exit(0)


def main():
    signal.signal(signal.SIGINT, signal_handler)

    load_accounts()
    init_audit_counter()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(5)

    print(f"[Server] Listening on {HOST}:{PORT} ...")

    try:
        while True:
            conn, addr = server.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[Server] Keyboard interrupt received.")
    finally:
        save_accounts()
        server.close()
        print("[Server] Server shutdown complete.")


if __name__ == "__main__":
    main()