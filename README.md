# COE817 Secure Banking System

A secure banking system built for the COE817 project. The system includes a multithreaded bank server and ATM clients that support account registration, login, deposit, withdrawal, and balance inquiry. It uses an authenticated key setup phase, derived session keys for encryption and MAC protection, and an encrypted audit log for transaction tracking. :contentReference[oaicite:0]{index=0}

## Features

- Secure bank server with support for multiple ATM client connections
- Account registration and login
- Deposit, withdrawal, and balance inquiry
- Authenticated key setup using a pre-shared key and nonces
- Key derivation for separate encryption and MAC keys
- Encrypted and integrity-protected client-server messages
- Encrypted audit logging
- GUI support for both the bank server and ATM client
- Multi-client demo support by running multiple ATM instances at once

The original project manual requires a bank server, ATM clients, secure transaction protocols, encrypted audit logging, and GUI interfaces for demo purposes. :contentReference[oaicite:1]{index=1}

---

## Project Structure

```text
project/
│
├── bank.py              # Main secure multithreaded bank server
├── atm.py               # Terminal ATM client
├── bank_gui.py          # GUI version of the bank server
├── atm_gui.py           # GUI version of the ATM client
├── decrypt.py           # Decrypts and displays the encrypted audit log
├── config.py            # Shared configuration values
├── crypto_utils.py      # Encryption, MAC, HKDF, handshake helpers
├── security_utils.py    # Password hashing, validation, amount parsing
├── protocol_utils.py    # Framed JSON socket send/receive helpers
├── accounts.dat         # Saved account data (generated locally)
├── audit.log            # Encrypted audit log (generated locally)
└── README.md
```
The original uploaded project already contained bank.py, atm.py, and decrypt.py, with encrypted audit logging and threaded client handling on the server side.

Security Design

This project follows the project requirements for secure communication between ATM clients and the bank server. The manual specifies that the protocol must authenticate both sides, generate a new Master Secret, derive separate encryption and MAC keys, secure deposit/withdraw/balance messages, and store encrypted audit information.

1. Authenticated Key Setup

The ATM client and bank server begin with a pre-shared key (PSK). During connection setup:

The ATM sends a client nonce
The server returns a server nonce and proof
The client verifies the server proof
The client sends its own proof
Both sides derive a shared Master Secret
Both sides derive:
an encryption key
a MAC key

This is an improved version of the original project logic, which already used a PSK, nonces, HKDF, encryption, and MAC verification.

2. Secure Transactions

After login, client requests such as deposit, withdrawal, balance, and logout are:

encrypted for confidentiality
authenticated with a MAC for integrity
protected with session IDs, sequence numbers, and timestamps to reduce replay attacks

The original uploaded server already handled register, login, deposit, withdraw, and balance, and protected client requests with encryption and MAC verification.

3. Encrypted Audit Log

Every important user action is written to an encrypted audit log. The project manual explicitly requires customer action logging and says the audit log should be encrypted to protect confidentiality.

The included decrypt.py file is used to inspect the encrypted audit log during testing or demo.

Requirements
Python 3.10+
cryptography package
Tkinter for GUI mode

Install dependencies with:

pip install cryptography

Tkinter is usually included with standard Python installations on Windows.

How to Run
Terminal Version

Start the server:

python bank.py

Start the ATM client:

python atm.py

You can run multiple ATM clients in separate terminals:

python atm.py ATM-1
python atm.py ATM-2
python atm.py ATM-3
GUI Version

Start the bank server GUI:

python bank_gui.py

Start the ATM GUI:

python atm_gui.py

Open multiple ATM GUI windows if you want to simulate multiple ATM machines.

Decrypt the Audit Log

After performing some transactions, run:

python decrypt.py

This matches the manual’s demonstration requirement of performing actions and then checking the audit log.

Demo Flow

A simple demo can be done like this:

Start the bank server
Start one ATM client
Register a new user
Log in
Perform 2–3 actions:
deposit
withdraw
balance inquiry
Open another ATM client and repeat with another user
Decrypt and inspect the audit log

This is directly aligned with the manual’s required demonstration steps.

Notes
accounts.dat stores account information locally
audit.log stores encrypted audit records locally
These files are generated during execution and should generally not be pushed to GitHub
The server is multithreaded, so it can handle multiple ATM clients at once

The original uploaded server creates a new thread for each client connection.

Recommended .gitignore
__pycache__/
*.pyc
*.pyo
*.pyd
.venv/
venv/
.env
.idea/
.vscode/
accounts.dat
audit.log
Report Alignment

This project is designed to support the sections required in the project report:

Introduction: purpose and goals of the secure banking system
Design: architecture, modules, key distribution, derived keys, transaction protection
Results: screenshots of GUI interfaces and outputs
Conclusion: lessons learned, leadership, and team contributions

These are the same report sections listed in the project manual.

Disclaimer

This project is an academic secure banking system for demonstration and coursework purposes. It is not intended for production banking use.


If you want, I can also make you a **shorter, cleaner GitHub-style README** that looks more polished on the repo page.
yes github style readme

Here’s a clean, polished GitHub-style README.md (shorter, nicer formatting, better for recruiters/TAs viewing your repo):

# 🔐 COE817 Secure Banking System

A secure banking system implementing encrypted client-server communication, authenticated key exchange, and protected financial transactions. Built for the COE817 project.

---

## 🚀 Features

- 🔑 Authenticated key exchange using pre-shared key (PSK) + nonces  
- 🔒 End-to-end encrypted communication (Fernet + MAC)  
- 💳 Banking operations:
  - Register / Login
  - Deposit / Withdraw
  - Balance inquiry  
- 🧾 Encrypted audit logging with decrypt tool  
- 🧵 Multithreaded server (handles multiple ATM clients)  
- 🖥️ GUI for both bank server and ATM client  
- 🔁 Replay protection (session ID, sequence numbers, timestamps)  

---

## 🏗️ Architecture

```text
ATM Client(s)  ⇄  Secure Channel  ⇄  Bank Server
                     ↓
             Encryption + MAC
                     ↓
              Account Storage
                     ↓
            Encrypted Audit Log
Each client establishes a secure session with the server
Messages are encrypted and authenticated
Server processes requests concurrently using threads
```
🔐 Security Overview
Key Exchange
Uses PSK + client/server nonces
Derives a Master Secret
Expands into:
Encryption key
MAC key
Data Protection
All messages:
Encrypted (confidentiality)
MAC-verified (integrity)
Replay protection via:
Session IDs
Sequence numbers
Timestamps
Password Security
Passwords are hashed with PBKDF2 + salt
No plaintext passwords stored
Audit Logging
All actions logged (login, deposit, withdraw, etc.)
Logs are encrypted
decrypt.py used for inspection
📂 Project Structure
```
bank.py              # Core bank server
atm.py               # CLI ATM client
bank_gui.py          # GUI server
atm_gui.py           # GUI ATM client
decrypt.py           # Audit log decryptor

config.py            # Shared config
crypto_utils.py      # Encryption + key derivation
security_utils.py    # Password hashing + validation
protocol_utils.py    # Socket helpers
```
⚙️ Installation
pip install cryptography

Tkinter is included with standard Python installations.
```
▶️ Running the Project
🖥️ Server (GUI)
python bank_gui.py
🏧 ATM Client (GUI)
python atm_gui.py

Run multiple ATM clients to simulate multiple machines.
```
💻 Terminal Mode (Optional)
python bank.py
python atm.py

Multiple clients:

python atm.py ATM-1
python atm.py ATM-2
🧪 Demo Flow
```
Start server
Open 2–3 ATM clients
Register + login
Perform:
deposit
withdraw
balance
Decrypt audit log
```
📜 Example Audit Log (Decrypted)
```
#1 user=alice action=LOGIN status=SUCCESS ...
#2 user=alice action=DEPOSIT amount=50.00 ...
#3 user=alice action=BALANCE ...
```
📌 Notes
accounts.dat and audit.log are generated locally
Do not commit them to GitHub
Server supports multiple clients via threading
🧠 Learning Outcomes
Secure protocol design
Key derivation (HKDF)
Message authentication (HMAC)
Secure socket programming
Defensive programming (validation, replay protection)
