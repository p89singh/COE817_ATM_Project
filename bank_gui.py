import socket
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

import bank
from config import HOST, PORT, AUDIT_LOG_FILE


class BankServerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("COE817 Bank Server GUI")
        self.root.geometry("950x650")

        self.server_socket = None
        self.accept_thread = None
        self.server_running = False
        self.stop_event = threading.Event()

        self._build_ui()
        self.refresh_accounts()
        self.refresh_audit_log()

    def _build_ui(self):
        top_frame = ttk.Frame(self.root, padding=10)
        top_frame.pack(fill="x")

        self.status_var = tk.StringVar(value="Server Status: STOPPED")
        self.address_var = tk.StringVar(value=f"Host: {HOST}    Port: {PORT}")
        self.conn_var = tk.StringVar(value="Connections handled: 0")

        self.connection_count = 0

        ttk.Label(top_frame, textvariable=self.status_var, font=("Arial", 12, "bold")).pack(anchor="w")
        ttk.Label(top_frame, textvariable=self.address_var).pack(anchor="w", pady=(2, 0))
        ttk.Label(top_frame, textvariable=self.conn_var).pack(anchor="w", pady=(2, 8))

        button_frame = ttk.Frame(top_frame)
        button_frame.pack(fill="x", pady=(5, 10))

        self.start_btn = ttk.Button(button_frame, text="Start Server", command=self.start_server)
        self.start_btn.pack(side="left", padx=(0, 8))

        self.stop_btn = ttk.Button(button_frame, text="Stop Server", command=self.stop_server, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 8))

        ttk.Button(button_frame, text="Refresh Accounts", command=self.refresh_accounts).pack(side="left", padx=(0, 8))
        ttk.Button(button_frame, text="Refresh Audit Log", command=self.refresh_audit_log).pack(side="left", padx=(0, 8))
        ttk.Button(button_frame, text="Decrypt Audit Log", command=self.decrypt_audit_log).pack(side="left", padx=(0, 8))

        main_pane = ttk.Panedwindow(self.root, orient=tk.HORIZONTAL)
        main_pane.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        left_frame = ttk.Frame(main_pane, padding=8)
        right_frame = ttk.Frame(main_pane, padding=8)
        main_pane.add(left_frame, weight=1)
        main_pane.add(right_frame, weight=2)

        # Accounts panel
        ttk.Label(left_frame, text="Accounts / Balances", font=("Arial", 11, "bold")).pack(anchor="w")
        self.accounts_tree = ttk.Treeview(left_frame, columns=("user", "balance"), show="headings", height=18)
        self.accounts_tree.heading("user", text="Username")
        self.accounts_tree.heading("balance", text="Balance")
        self.accounts_tree.column("user", width=140)
        self.accounts_tree.column("balance", width=120)
        self.accounts_tree.pack(fill="both", expand=True, pady=(8, 10))

        # Log panel
        ttk.Label(right_frame, text="Server Log", font=("Arial", 11, "bold")).pack(anchor="w")
        self.log_box = scrolledtext.ScrolledText(right_frame, wrap=tk.WORD, height=14)
        self.log_box.pack(fill="both", expand=True, pady=(8, 10))

        ttk.Label(right_frame, text="Encrypted Audit Log File", font=("Arial", 11, "bold")).pack(anchor="w")
        self.audit_box = scrolledtext.ScrolledText(right_frame, wrap=tk.WORD, height=12)
        self.audit_box.pack(fill="both", expand=True, pady=(8, 0))

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def log(self, message: str):
        self.log_box.insert(tk.END, message + "\n")
        self.log_box.see(tk.END)

    def start_server(self):
        if self.server_running:
            return

        try:
            bank.load_accounts()
            bank.init_audit_counter()

            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((HOST, PORT))
            self.server_socket.listen(5)
            self.server_socket.settimeout(1.0)

            self.stop_event.clear()
            self.server_running = True
            self.status_var.set("Server Status: RUNNING")
            self.start_btn.config(state="disabled")
            self.stop_btn.config(state="normal")

            self.accept_thread = threading.Thread(target=self.accept_loop, daemon=True)
            self.accept_thread.start()

            self.log(f"[GUI] Server started on {HOST}:{PORT}")
        except Exception as e:
            self.server_running = False
            messagebox.showerror("Start Error", f"Could not start server:\n{e}")
            self.log(f"[GUI] Failed to start server: {e}")

    def stop_server(self):
        if not self.server_running:
            return

        self.stop_event.set()
        self.server_running = False

        try:
            if self.server_socket:
                self.server_socket.close()
                self.server_socket = None
        except Exception:
            pass

        bank.save_accounts()

        self.status_var.set("Server Status: STOPPED")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.log("[GUI] Server stopped.")

    def accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, addr = self.server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception as e:
                self.root.after(0, lambda err=e: self.log(f"[GUI] Accept loop error: {err}"))
                break

            self.connection_count += 1
            self.root.after(0, lambda a=addr: self._on_new_connection(a))

            t = threading.Thread(target=self._handle_client_wrapper, args=(conn, addr), daemon=True)
            t.start()

    def _on_new_connection(self, addr):
        self.conn_var.set(f"Connections handled: {self.connection_count}")
        self.log(f"[GUI] Connection accepted from {addr[0]}:{addr[1]}")

    def _handle_client_wrapper(self, conn, addr):
        try:
            bank.handle_client(conn, addr)
        except Exception as e:
            self.root.after(0, lambda err=e, a=addr: self.log(f"[GUI] Client thread error for {a}: {err}"))
        finally:
            self.root.after(0, self.refresh_accounts)

    def refresh_accounts(self):
        for item in self.accounts_tree.get_children():
            self.accounts_tree.delete(item)

        try:
            with bank.accounts_lock:
                for username in sorted(bank.accounts.keys()):
                    balance = bank.accounts[username].get("balance", "0.00")
                    self.accounts_tree.insert("", tk.END, values=(username, balance))
        except Exception as e:
            self.log(f"[GUI] Could not refresh accounts: {e}")

    def refresh_audit_log(self):
        self.audit_box.delete("1.0", tk.END)
        try:
            with open(AUDIT_LOG_FILE, "rb") as f:
                content = f.read().decode(errors="replace")
            if not content.strip():
                self.audit_box.insert(tk.END, "[Encrypted audit log is empty]\n")
            else:
                self.audit_box.insert(tk.END, content)
        except FileNotFoundError:
            self.audit_box.insert(tk.END, "[No audit.log file yet]\n")
        except Exception as e:
            self.audit_box.insert(tk.END, f"[Error reading audit log: {e}]\n")

    def decrypt_audit_log(self):
        self.log("[GUI] Decrypting audit log...")
        try:
            from decrypt import main as decrypt_main

            popup = tk.Toplevel(self.root)
            popup.title("Decrypted Audit Log")
            popup.geometry("900x450")

            box = scrolledtext.ScrolledText(popup, wrap=tk.WORD)
            box.pack(fill="both", expand=True, padx=10, pady=10)

            try:
                from config import AUDIT_KEY
                from crypto_utils import decrypt_audit_line

                found = False
                with open(AUDIT_LOG_FILE, "rb") as f:
                    for line in f:
                        encrypted_line = line.strip()
                        if not encrypted_line:
                            continue
                        found = True
                        try:
                            decrypted = decrypt_audit_line(AUDIT_KEY, encrypted_line)
                            box.insert(tk.END, decrypted + "\n")
                        except Exception as e:
                            box.insert(tk.END, f"[AUDIT ERROR] Could not decrypt line: {e}\n")

                if not found:
                    box.insert(tk.END, "[AUDIT] No audit entries found.\n")
            except FileNotFoundError:
                box.insert(tk.END, "[AUDIT] File not found.\n")

        except Exception as e:
            messagebox.showerror("Decrypt Error", f"Could not decrypt audit log:\n{e}")
            self.log(f"[GUI] Decrypt error: {e}")

    def on_close(self):
        if self.server_running:
            self.stop_server()
        self.root.destroy()


def main():
    root = tk.Tk()
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    app = BankServerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()