import json
import socket
import time
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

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


class ATMGuiClient:
    def __init__(self, root):
        self.root = root
        self.root.title("COE817 ATM Client GUI")
        self.root.geometry("760x620")

        self.sock = None
        self.enc_key = None
        self.mac_key = None
        self.logged_in = False
        self.session_id = None
        self.next_seq = 1
        self.connected = False

        self._build_ui()
        self.set_logged_out_state()

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill="both", expand=True)

        ttk.Label(main, text="ATM Client", font=("Arial", 14, "bold")).pack(anchor="w")

        self.status_var = tk.StringVar(value=f"Disconnected from {HOST}:{PORT}")
        ttk.Label(main, textvariable=self.status_var).pack(anchor="w", pady=(4, 10))

        conn_frame = ttk.LabelFrame(main, text="Connection", padding=10)
        conn_frame.pack(fill="x", pady=(0, 10))

        ttk.Button(conn_frame, text="Connect", command=self.connect_to_server).pack(side="left", padx=(0, 8))
        ttk.Button(conn_frame, text="Disconnect", command=self.disconnect_from_server).pack(side="left")

        auth_frame = ttk.LabelFrame(main, text="Register / Login", padding=10)
        auth_frame.pack(fill="x", pady=(0, 10))

        ttk.Label(auth_frame, text="Username").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=(0, 6))
        self.username_entry = ttk.Entry(auth_frame, width=28)
        self.username_entry.grid(row=0, column=1, sticky="w", pady=(0, 6))

        ttk.Label(auth_frame, text="Password").grid(row=1, column=0, sticky="w", padx=(0, 8))
        self.password_entry = ttk.Entry(auth_frame, width=28, show="*")
        self.password_entry.grid(row=1, column=1, sticky="w")

        button_row = ttk.Frame(auth_frame)
        button_row.grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 0))

        self.register_btn = ttk.Button(button_row, text="Register", command=self.register)
        self.register_btn.pack(side="left", padx=(0, 8))

        self.login_btn = ttk.Button(button_row, text="Login", command=self.login)
        self.login_btn.pack(side="left", padx=(0, 8))

        self.logout_btn = ttk.Button(button_row, text="Logout", command=self.logout)
        self.logout_btn.pack(side="left", padx=(0, 8))

        self.tamper_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(button_row, text="Tamper next request", variable=self.tamper_var).pack(side="left")

        txn_frame = ttk.LabelFrame(main, text="Transactions", padding=10)
        txn_frame.pack(fill="x", pady=(0, 10))

        ttk.Label(txn_frame, text="Amount").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=(0, 6))
        self.amount_entry = ttk.Entry(txn_frame, width=20)
        self.amount_entry.grid(row=0, column=1, sticky="w", pady=(0, 6))

        txn_btn_row = ttk.Frame(txn_frame)
        txn_btn_row.grid(row=1, column=0, columnspan=2, sticky="w")

        self.deposit_btn = ttk.Button(txn_btn_row, text="Deposit", command=self.deposit)
        self.deposit_btn.pack(side="left", padx=(0, 8))

        self.withdraw_btn = ttk.Button(txn_btn_row, text="Withdraw", command=self.withdraw)
        self.withdraw_btn.pack(side="left", padx=(0, 8))

        self.balance_btn = ttk.Button(txn_btn_row, text="Balance", command=self.balance)
        self.balance_btn.pack(side="left", padx=(0, 8))

        self.result_box = scrolledtext.ScrolledText(main, wrap=tk.WORD, height=18)
        self.result_box.pack(fill="both", expand=True, pady=(8, 0))

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def log(self, message: str):
        self.result_box.insert(tk.END, message + "\n")
        self.result_box.see(tk.END)

    def set_logged_out_state(self):
        self.logged_in = False
        self.session_id = None
        self.next_seq = 1

        self.logout_btn.config(state="disabled")
        self.deposit_btn.config(state="disabled")
        self.withdraw_btn.config(state="disabled")
        self.balance_btn.config(state="disabled")
        self.register_btn.config(state="normal")
        self.login_btn.config(state="normal")

    def set_logged_in_state(self):
        self.logout_btn.config(state="normal")
        self.deposit_btn.config(state="normal")
        self.withdraw_btn.config(state="normal")
        self.balance_btn.config(state="normal")
        self.register_btn.config(state="disabled")
        self.login_btn.config(state="disabled")

    def connect_to_server(self):
        if self.connected:
            messagebox.showinfo("Already Connected", "Already connected to the server.")
            return

        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((HOST, PORT))

            self.enc_key, self.mac_key = self.establish_secure_channel(self.sock)
            self.connected = True
            self.status_var.set(f"Connected securely to {HOST}:{PORT}")
            self.log("[GUI] Secure channel established.")
        except Exception as e:
            self.connected = False
            self.sock = None
            messagebox.showerror("Connection Error", f"Could not connect:\n{e}")
            self.log(f"[GUI] Connection failed: {e}")

    def disconnect_from_server(self):
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass

        self.sock = None
        self.enc_key = None
        self.mac_key = None
        self.connected = False
        self.status_var.set(f"Disconnected from {HOST}:{PORT}")
        self.set_logged_out_state()
        self.log("[GUI] Disconnected.")

    def establish_secure_channel(self, sock):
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

    def tamper_payload(self, payload: dict) -> dict:
        tampered = dict(payload)
        original_hmac = tampered["hmac"]
        replacement = "A" if original_hmac[0] != "A" else "B"
        tampered["hmac"] = replacement + original_hmac[1:]
        return tampered

    def send_secure_request(self, req: dict):
        if not self.connected or not self.sock:
            raise ValueError("Not connected to server.")

        req_plain = json.dumps(req).encode()
        payload = encrypt_and_mac(self.enc_key, self.mac_key, req_plain)

        if self.tamper_var.get():
            payload = self.tamper_payload(payload)
            self.log("[GUI] Tamper mode used for this request.")
            self.tamper_var.set(False)

        send_framed_json(self.sock, payload)

    def receive_secure_response(self):
        incoming = recv_framed_json(self.sock)
        if incoming is None:
            return None

        plaintext = decrypt_and_verify(self.enc_key, self.mac_key, incoming)
        return json.loads(plaintext.decode())

    def register(self):
        if not self.connected:
            messagebox.showwarning("Not Connected", "Connect to the server first.")
            return

        username = self.username_entry.get().strip()
        password = self.password_entry.get()

        req = {
            "cmd": "register",
            "username": username,
            "password": password,
        }

        try:
            self.send_secure_request(req)
            resp = self.receive_secure_response()
            if resp is None:
                self.log("[GUI] Server closed connection.")
                self.disconnect_from_server()
                return
            self.log(f"[REGISTER] {resp}")
        except Exception as e:
            self.log(f"[REGISTER ERROR] {e}")
            messagebox.showerror("Register Error", str(e))

    def login(self):
        if not self.connected:
            messagebox.showwarning("Not Connected", "Connect to the server first.")
            return

        username = self.username_entry.get().strip()
        password = self.password_entry.get()

        req = {
            "cmd": "login",
            "username": username,
            "password": password,
        }

        try:
            self.send_secure_request(req)
            resp = self.receive_secure_response()
            if resp is None:
                self.log("[GUI] Server closed connection.")
                self.disconnect_from_server()
                return

            self.log(f"[LOGIN] {resp}")

            if resp.get("status") == "ok":
                self.logged_in = True
                self.session_id = resp["session_id"]
                self.next_seq = 1
                self.set_logged_in_state()
        except Exception as e:
            self.log(f"[LOGIN ERROR] {e}")
            messagebox.showerror("Login Error", str(e))

    def build_auth_request(self, cmd: str, amount: str | None = None):
        req = {
            "cmd": cmd,
            "session_id": self.session_id,
            "seq": self.next_seq,
            "timestamp": int(time.time()),
        }
        if amount is not None:
            req["amount"] = amount
        return req

    def deposit(self):
        self._do_transaction("deposit")

    def withdraw(self):
        self._do_transaction("withdraw")

    def balance(self):
        self._do_transaction("balance")

    def logout(self):
        self._do_transaction("logout")

    def _do_transaction(self, cmd: str):
        if not self.connected:
            messagebox.showwarning("Not Connected", "Connect to the server first.")
            return

        if not self.logged_in:
            messagebox.showwarning("Not Logged In", "Login first.")
            return

        amount = None
        if cmd in ("deposit", "withdraw"):
            amount = self.amount_entry.get().strip()

        req = self.build_auth_request(cmd, amount)

        try:
            self.send_secure_request(req)
            self.next_seq += 1

            resp = self.receive_secure_response()
            if resp is None:
                self.log("[GUI] Server closed connection.")
                self.disconnect_from_server()
                return

            self.log(f"[{cmd.upper()}] {resp}")

            if cmd == "logout" and resp.get("status") == "ok":
                self.set_logged_out_state()
        except Exception as e:
            self.log(f"[{cmd.upper()} ERROR] {e}")
            messagebox.showerror("Transaction Error", str(e))

    def on_close(self):
        self.disconnect_from_server()
        self.root.destroy()


def main():
    root = tk.Tk()
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    app = ATMGuiClient(root)
    root.mainloop()


if __name__ == "__main__":
    main()