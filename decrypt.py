from config import AUDIT_KEY, AUDIT_LOG_FILE
from crypto_utils import decrypt_audit_line


def main():
    try:
        with open(AUDIT_LOG_FILE, "rb") as f_in:
            found = False
            for line in f_in:
                encrypted_line = line.strip()
                if not encrypted_line:
                    continue

                found = True
                try:
                    decrypted = decrypt_audit_line(AUDIT_KEY, encrypted_line)
                    print(f"[AUDIT] {decrypted}")
                except Exception as e:
                    print(f"[AUDIT ERROR] Could not decrypt line: {e}")

            if not found:
                print("[AUDIT] No audit entries found.")

    except FileNotFoundError:
        print(f"[AUDIT] File not found: {AUDIT_LOG_FILE}")


if __name__ == "__main__":
    main()